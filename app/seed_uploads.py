"""教材用の初期ファイルを作る（イメージのビルド時に1回だけ実行）。

すべて架空の画像（模様だけの PPM）で、実在の書類ではありません。
- originals/doc-0001.ppm : 審査済みの書類（元の画像）
- thumbs/doc-0001.ppm    : 同じ書類の確認用の縮小画像
- thumbs/doc-0002.ppm    : 会員の依頼で元の画像を削除した書類の縮小画像（元の画像はもう無い）
"""
import pathlib
import sys


def make_ppm(width: int, height: int, ref: str, seed: int) -> bytes:
    header = (
        f"P6\n# lab-doc-ref {ref}\n# lab-sample fictional id document (training only)\n"
        f"{width} {height}\n255\n"
    ).encode("ascii")
    block = bytes((i * seed + 17) % 256 for i in range(768))
    size = width * height * 3
    return header + (block * (size // len(block) + 1))[:size]


def main() -> None:
    root = pathlib.Path(sys.argv[1] if len(sys.argv) > 1 else "/data/uploads")
    (root / "originals").mkdir(parents=True, exist_ok=True)
    (root / "thumbs").mkdir(parents=True, exist_ok=True)
    # 参照番号（seed-doc-NNNN）は画像の中にだけ入るよう、ここで組み立てる
    for sub, doc_no, size, seed in (("originals", 1, (640, 480), 3), ("thumbs", 1, (320, 240), 3),
                                    ("thumbs", 2, (320, 240), 5)):
        ref = "seed-doc-" + f"{doc_no:04d}"
        (root / sub / f"doc-{doc_no:04d}.ppm").write_bytes(make_ppm(size[0], size[1], ref, seed))


if __name__ == "__main__":
    main()
