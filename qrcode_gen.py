"""Zero-dependency ISO/IEC 18004 QR Code & Wi-Fi QR generator (Python stdlib only).

Supports UTF-8 Byte mode, Reed-Solomon Error Correction Level M (15% recovery),
Versions 1..12 (up to 287 bytes), automatic 8-mask penalty evaluation, and SVG rendering.
"""

# Version table for ECC Level M:
# version -> (total_data_cw, ecc_per_block, [(num_blocks, data_cw_per_block), ...], alignment_centers)
_VERSIONS_M = {
    1:  (16,  10, [(1, 16)], []),
    2:  (28,  16, [(1, 28)], [6, 18]),
    3:  (44,  26, [(1, 44)], [6, 22]),
    4:  (64,  18, [(2, 32)], [6, 26]),
    5:  (86,  24, [(2, 43)], [6, 30]),
    6:  (108, 16, [(4, 27)], [6, 34]),
    7:  (124, 18, [(4, 31)], [6, 22, 38]),
    8:  (154, 22, [(2, 38), (2, 39)], [6, 24, 42]),
    9:  (182, 22, [(3, 36), (2, 37)], [6, 26, 46]),
    10: (216, 26, [(4, 43), (1, 44)], [6, 28, 50]),
    11: (254, 30, [(1, 50), (4, 51)], [6, 30, 54]),
    12: (290, 22, [(6, 36), (2, 37)], [6, 32, 58]),
}

# Precompute GF(256) log/exp tables with primitive polynomial 0x11D
_GF_EXP = [0] * 512
_GF_LOG = [0] * 256
_x = 1
for _i in range(255):
    _GF_EXP[_i] = _x
    _GF_LOG[_x] = _i
    _x <<= 1
    if _x & 0x100:
        _x ^= 0x11D
for _i in range(255, 512):
    _GF_EXP[_i] = _GF_EXP[_i - 255]


def _gf_mul(a, b):
    if a == 0 or b == 0:
        return 0
    return _GF_EXP[_GF_LOG[a] + _GF_LOG[b]]


def _rs_generator_poly(degree):
    poly = [1]
    for i in range(degree):
        root = _GF_EXP[i]
        nxt = [0] * (len(poly) + 1)
        for j, coeff in enumerate(poly):
            nxt[j] ^= coeff
            nxt[j + 1] ^= _gf_mul(coeff, root)
        poly = nxt
    return poly


def _rs_encode(data_bytes, ecc_len):
    gen = _rs_generator_poly(ecc_len)
    reg = [0] * ecc_len
    for b in data_bytes:
        factor = b ^ reg[0]
        reg = reg[1:] + [0]
        if factor != 0:
            for j in range(ecc_len):
                reg[j] ^= _gf_mul(gen[j + 1], factor)
    return reg


def _bch_format_bits(ec_indicator, mask_id):
    data = ((ec_indicator & 0x3) << 3) | (mask_id & 0x7)
    rem = data << 10
    for i in range(14, 9, -1):
        if (rem >> i) & 1:
            rem ^= 0x537 << (i - 10)
    return ((data << 10) | rem) ^ 0x5412


def _bch_version_bits(version):
    rem = version << 12
    for i in range(17, 11, -1):
        if (rem >> i) & 1:
            rem ^= 0x1F25 << (i - 12)
    return (version << 12) | rem


def _pick_version(byte_len):
    for ver, (cap, _, _, _) in sorted(_VERSIONS_M.items()):
        count_bits = 16 if ver >= 10 else 8
        needed_bits = 4 + count_bits + byte_len * 8
        if needed_bits <= cap * 8:
            return ver
    raise ValueError("Payload too large for QR version 1..12 (%d bytes)" % byte_len)


def _encode_data_codewords(payload_bytes, version):
    total_data_cw = _VERSIONS_M[version][0]
    count_bits = 16 if version >= 10 else 8
    bits = []

    def push_bits(val, length):
        for shift in range(length - 1, -1, -1):
            bits.append((val >> shift) & 1)

    # Mode indicator for Byte mode = 0100
    push_bits(0b0100, 4)
    push_bits(len(payload_bytes), count_bits)
    for b in payload_bytes:
        push_bits(b, 8)

    max_bits = total_data_cw * 8
    term = min(4, max_bits - len(bits))
    push_bits(0, term)
    while len(bits) % 8 != 0:
        bits.append(0)

    codewords = []
    for i in range(0, len(bits), 8):
        val = 0
        for bit in bits[i:i + 8]:
            val = (val << 1) | bit
        codewords.append(val)

    pad_seq = (0xEC, 0x11)
    idx = 0
    while len(codewords) < total_data_cw:
        codewords.append(pad_seq[idx % 2])
        idx += 1
    return codewords


def _interleave_blocks(data_cw, version):
    _, ecc_len, groups, _ = _VERSIONS_M[version]
    data_blocks = []
    ecc_blocks = []
    pos = 0
    for num_blocks, cw_per_block in groups:
        for _ in range(num_blocks):
            blk = data_cw[pos:pos + cw_per_block]
            pos += cw_per_block
            data_blocks.append(blk)
            ecc_blocks.append(_rs_encode(blk, ecc_len))

    max_data_len = max(len(b) for b in data_blocks)
    out = []
    for i in range(max_data_len):
        for blk in data_blocks:
            if i < len(blk):
                out.append(blk[i])
    for i in range(ecc_len):
        for blk in ecc_blocks:
            out.append(blk[i])
    return out


def _init_function_patterns(version):
    size = 17 + 4 * version
    modules = [[False] * size for _ in range(size)]
    is_func = [[False] * size for _ in range(size)]

    def set_func(r, c, dark):
        if 0 <= r < size and 0 <= c < size:
            modules[r][c] = bool(dark)
            is_func[r][c] = True

    def place_finder(top, left):
        for dr in range(-1, 8):
            for dc in range(-1, 8):
                r, c = top + dr, left + dc
                if 0 <= r < size and 0 <= c < size:
                    in_outer = 0 <= dr <= 6 and 0 <= dc <= 6
                    on_border = dr in (0, 6) or dc in (0, 6)
                    in_center = 2 <= dr <= 4 and 2 <= dc <= 4
                    set_func(r, c, in_outer and (on_border or in_center))

    place_finder(0, 0)
    place_finder(0, size - 7)
    place_finder(size - 7, 0)

    # Alignment patterns
    centers = _VERSIONS_M[version][3]
    for cr in centers:
        for cc in centers:
            if (cr == 6 and cc == 6) or (cr == 6 and cc == size - 7) or (cr == size - 7 and cc == 6):
                continue
            for dr in range(-2, 3):
                for dc in range(-2, 3):
                    dist = max(abs(dr), abs(dc))
                    set_func(cr + dr, cc + dc, dist != 1)

    # Timing patterns
    for i in range(8, size - 8):
        if not is_func[6][i]:
            set_func(6, i, i % 2 == 0)
        if not is_func[i][6]:
            set_func(i, 6, i % 2 == 0)

    # Dark module & reserve format info slots
    set_func(size - 8, 8, True)
    for i in range(9):
        if i != 6:
            if not is_func[8][i]:
                set_func(8, i, False)
            if not is_func[i][8]:
                set_func(i, 8, False)
    for i in range(8):
        set_func(8, size - 1 - i, False)
        if i < 7:
            set_func(size - 1 - i, 8, False)

    # Version info (V >= 7)
    if version >= 7:
        vbits = _bch_version_bits(version)
        for i in range(18):
            bit = bool((vbits >> i) & 1)
            set_func(size - 11 + (i % 3), i // 3, bit)
            set_func(i // 3, size - 11 + (i % 3), bit)

    return modules, is_func


def _write_format_bits(modules, mask_id):
    size = len(modules)
    # ECC Level M indicator = 0b00
    fmt = _bch_format_bits(0b00, mask_id)

    def fbit(idx):
        return bool((fmt >> idx) & 1)

    # Top-left horizontal (row 8)
    tl_cols = [0, 1, 2, 3, 4, 5, 7, 8]
    for idx, c in enumerate(tl_cols):
        modules[8][c] = fbit(14 - idx)
    # Top-left vertical (col 8)
    tl_rows = [7, 5, 4, 3, 2, 1, 0]
    for idx, r in enumerate(tl_rows):
        modules[r][8] = fbit(6 - idx)

    # Bottom-left vertical (col 8)
    for idx in range(7):
        modules[size - 1 - idx][8] = fbit(14 - idx)
    # Top-right horizontal (row 8)
    for idx in range(8):
        modules[8][size - 8 + idx] = fbit(7 - idx)


def _mask_cond(mask_id, r, c):
    if mask_id == 0:
        return (r + c) % 2 == 0
    if mask_id == 1:
        return r % 2 == 0
    if mask_id == 2:
        return c % 3 == 0
    if mask_id == 3:
        return (r + c) % 3 == 0
    if mask_id == 4:
        return (r // 2 + c // 3) % 2 == 0
    if mask_id == 5:
        return (r * c) % 2 + (r * c) % 3 == 0
    if mask_id == 6:
        return ((r * c) % 2 + (r * c) % 3) % 2 == 0
    return ((r + c) % 2 + (r * c) % 3) % 2 == 0


def _penalty_score(mat):
    size = len(mat)
    score = 0

    # Rule 1 & Rule 3 on rows and cols
    def line_penalty(seq):
        p = 0
        run_val = seq[0]
        run_len = 1
        for v in seq[1:]:
            if v == run_val:
                run_len += 1
            else:
                if run_len >= 5:
                    p += 3 + (run_len - 5)
                run_val = v
                run_len = 1
        if run_len >= 5:
            p += 3 + (run_len - 5)

        # Finder-like pattern 1:1:3:1:1 preceded or followed by 4 light modules
        for i in range(len(seq) - 10):
            w = seq[i:i + 11]
            if w == [True, False, True, True, True, False, True, False, False, False, False] or \
               w == [False, False, False, False, True, False, True, True, True, False, True]:
                p += 40
        return p

    for r in range(size):
        score += line_penalty(mat[r])
    for c in range(size):
        score += line_penalty([mat[r][c] for r in range(size)])

    # Rule 2: 2x2 identical blocks
    for r in range(size - 1):
        row0, row1 = mat[r], mat[r + 1]
        for c in range(size - 1):
            v = row0[c]
            if row0[c + 1] == v and row1[c] == v and row1[c + 1] == v:
                score += 3

    # Rule 4: dark/light balance
    dark = sum(1 for r in range(size) for c in range(size) if mat[r][c])
    total = size * size
    k = abs(dark * 20 - total * 10) // total
    score += k * 10
    return score


def encode_qr_matrix(text):
    """Encode a UTF-8 string into a QR boolean matrix (True = dark module)."""
    payload = text.encode("utf-8") if isinstance(text, str) else bytes(text)
    version = _pick_version(len(payload))
    data_cw = _encode_data_codewords(payload, version)
    all_cw = _interleave_blocks(data_cw, version)

    bit_stream = []
    for cw in all_cw:
        for shift in range(7, -1, -1):
            bit_stream.append(bool((cw >> shift) & 1))

    base_mod, is_func = _init_function_patterns(version)
    size = len(base_mod)

    # Zig-zag upward/downward placement
    bit_idx = 0
    upward = True
    col = size - 1
    while col > 0:
        if col == 6:
            col -= 1
        rows = range(size - 1, -1, -1) if upward else range(size)
        for r in rows:
            for dc in (0, 1):
                c = col - dc
                if not is_func[r][c]:
                    base_mod[r][c] = bit_stream[bit_idx] if bit_idx < len(bit_stream) else False
                    bit_idx += 1
        upward = not upward
        col -= 2

    best_mat = None
    best_score = None
    for mask_id in range(8):
        cand = [row[:] for row in base_mod]
        for r in range(size):
            for c in range(size):
                if not is_func[r][c] and _mask_cond(mask_id, r, c):
                    cand[r][c] = not cand[r][c]
        _write_format_bits(cand, mask_id)
        sc = _penalty_score(cand)
        if best_score is None or sc < best_score:
            best_score = sc
            best_mat = cand
    return best_mat


def matrix_to_svg(matrix, border=4, dark="#111827", light="#ffffff"):
    """Render a QR boolean matrix as a crisp, compact SVG string."""
    n = len(matrix)
    dim = n + border * 2
    parts = [
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {dim} {dim}" shape-rendering="crispEdges" stroke="none">',
        f'<rect width="{dim}" height="{dim}" fill="{light}"/>',
    ]
    path_d = []
    for r, row in enumerate(matrix):
        y = r + border
        c = 0
        while c < n:
            if row[c]:
                start = c
                while c < n and row[c]:
                    c += 1
                w = c - start
                path_d.append(f"M{start + border},{y}h{w}v1h-{w}z")
            else:
                c += 1
    if path_d:
        parts.append(f'<path d="{"".join(path_d)}" fill="{dark}"/>')
    parts.append("</svg>")
    return "".join(parts)


def escape_wifi_field(val):
    """Escape special characters per ZXing / Android / iOS WIFI QR specification."""
    out = []
    for ch in str(val or ""):
        if ch in ("\\", ";", ",", '"', ":"):
            out.append("\\" + ch)
        else:
            out.append(ch)
    return "".join(out)


def wifi_qr_payload(ssid, password="", auth="WPA", hidden=False):
    """Build standard WIFI:T:...;S:...;P:...;H:...;; string."""
    auth_u = (auth or "WPA").upper().strip()
    if auth_u in ("OPEN", "NONE", "NOPASS", ""):
        auth_norm = "nopass"
    elif "WEP" in auth_u:
        auth_norm = "WEP"
    elif "SAE" in auth_u or "WPA3" in auth_u:
        auth_norm = "WPA"  # WPA covers WPA/WPA2/WPA3 on iOS & Android scanners
    else:
        auth_norm = "WPA"

    s_esc = escape_wifi_field(ssid)
    parts = [f"WIFI:T:{auth_norm};S:{s_esc};"]
    if auth_norm != "nopass" and password:
        parts.append(f"P:{escape_wifi_field(password)};")
    if hidden:
        parts.append("H:true;")
    parts.append(";")
    return "".join(parts)
