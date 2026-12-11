"""PPM（P6）形式の画像の読み取りと縮小画像の作成（外部ライブラリなし）。"""

THUMB_W, THUMB_H = 320, 240
_WS = b" \t\r\n"


def parse(data: bytes):
    """(幅, 高さ, コメント行のリスト, 画素データ) を返す。形式が違えば ValueError。"""
    if not data.startswith(b"P6"):
        raise ValueError("not_ppm")
    pos, n = 2, len(data)
    nums: list[int] = []
    comments: list[bytes] = []
    while len(nums) < 3:
        while pos < n and data[pos] in _WS:
            pos += 1
        if pos >= n:
            raise ValueError("truncated")
        if data[pos] == 0x23:  # '#'
            end = data.find(b"\n", pos)
            if end < 0:
                raise ValueError("truncated")
            comments.append(data[pos + 1:end].strip())
            pos = end + 1
            continue
        start = pos
        while pos < n and data[pos] not in _WS and data[pos] != 0x23:
            pos += 1
        token = data[start:pos]
        if not token.isdigit():
            raise ValueError("bad_header")
        nums.append(int(token))
    if pos >= n or data[pos] not in _WS:
        raise ValueError("bad_header")
    pos += 1
    width, height, maxval = nums
    if not (1 <= width <= 4096 and 1 <= height <= 4096 and 1 <= maxval <= 255):
        raise ValueError("bad_size")
    size = width * height * 3
    pixels = data[pos:pos + size]
    if len(pixels) != size:
        raise ValueError("truncated")
    return width, height, comments, pixels


def make_thumbnail(data: bytes) -> bytes:
    """確認用の縮小画像（320×240）を作る。コメント行（書類の参照番号など）は引き継ぐ。"""
    width, height, comments, pixels = parse(data)
    out = bytearray(THUMB_W * THUMB_H * 3)
    for y in range(THUMB_H):
        row = (y * height // THUMB_H) * width * 3
        for x in range(THUMB_W):
            i = row + (x * width // THUMB_W) * 3
            o = (y * THUMB_W + x) * 3
            out[o:o + 3] = pixels[i:i + 3]
    header = b"P6\n" + b"".join(b"# " + c + b"\n" for c in comments) + f"{THUMB_W} {THUMB_H}\n255\n".encode()
    return header + bytes(out)
