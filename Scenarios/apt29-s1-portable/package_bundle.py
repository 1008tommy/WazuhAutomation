"""Create a shareable ZIP of the reviewed definitions and tooling only."""

import argparse
import zipfile
from pathlib import Path

from check_bundle import HERE, validate_local


def bundle_files():
    fixed = (
        "README.md", "manifest.json", "source-files.json",
        "payload-requirements.json", "facts.example.json", "facts.example.yml",
        "audit_caldera.py", "check_bundle.py", "install_definitions.py",
        "patch_upload.py", "payload_bundle.py", "make_fact_source.py",
    )
    files = [HERE / name for name in fixed]
    files += sorted((HERE / "exports").glob("*.yaml"))
    files += sorted((HERE / "adversaries").glob("*.yml"))
    files += sorted((HERE / "abilities").rglob("*.yml"))
    if len(files) != 32 or any(not path.is_file() for path in files):
        raise ValueError("Expected 32 bundle files; run check_bundle.py and inspect the folder")
    return files


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, default=HERE / "apt29-s1-definitions.zip")
    parser.add_argument("--force", action="store_true", help="Replace an existing output ZIP")
    args = parser.parse_args()
    validate_local()
    output = args.output.expanduser().resolve()
    if output.exists() and not args.force:
        parser.error(f"Output already exists: {output}; use --force to replace it")
    files = bundle_files()
    with zipfile.ZipFile(output, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        for path in files:
            archive.write(path, arcname=str(Path("apt29-s1-portable") / path.relative_to(HERE)))
    print(f"Packaged {len(files)} definitions and tooling files: {output}")
    print("No separate payload binaries, private-key files, source audit, or uploader body were included")


if __name__ == "__main__":
    main()
