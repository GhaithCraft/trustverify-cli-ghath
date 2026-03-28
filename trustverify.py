#!/usr/bin/env python3
"""TrustVerify - CLI tool for file integrity and authenticity.

Prepared by: Ghath Alhalabieh
Student ID: 210208868
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, Iterable, List, Tuple

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.serialization import (
    BestAvailableEncryption,
    Encoding,
    NoEncryption,
    PrivateFormat,
    PublicFormat,
)
from cryptography.exceptions import InvalidSignature

MANIFEST_DEFAULT = "metadata.json"
SIGNATURE_DEFAULT = "metadata.sig"
PRIVATE_DEFAULT = "private_key.pem"
PUBLIC_DEFAULT = "public_key.pem"


@dataclass
class CheckResult:
    modified: List[str]
    missing: List[str]
    new: List[str]
    unchanged: List[str]

    @property
    def ok(self) -> bool:
        return not self.modified and not self.missing and not self.new


def sha256_file(file_path: Path) -> str:
    """Compute SHA-256 hash for a file in streaming mode."""
    hasher = hashlib.sha256()
    with file_path.open("rb") as f:
        for chunk in iter(lambda: f.read(8192), b""):
            hasher.update(chunk)
    return hasher.hexdigest()


def sha256_bytes(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def iter_files(directory: Path, exclude_names: Iterable[str]) -> Iterable[Path]:
    excluded = set(exclude_names)
    for path in sorted(directory.rglob("*")):
        if not path.is_file():
            continue
        if path.name in excluded:
            continue
        yield path


def build_manifest(directory: Path, exclude_names: Iterable[str]) -> Dict[str, Any]:
    directory = directory.resolve()
    files: Dict[str, Dict[str, Any]] = {}
    for file_path in iter_files(directory, exclude_names):
        rel_path = file_path.relative_to(directory).as_posix()
        files[rel_path] = {
            "sha256": sha256_file(file_path),
            "size_bytes": file_path.stat().st_size,
        }

    manifest = {
        "manifest_version": 1,
        "root_directory": directory.name,
        "hash_algorithm": "SHA-256",
        "file_count": len(files),
        "files": files,
    }
    return manifest


def save_json(data: Dict[str, Any], output_path: Path) -> None:
    with output_path.open("w", encoding="utf-8") as f:
        json.dump(data, f, indent=2, ensure_ascii=False, sort_keys=True)
        f.write("\n")


def load_json(path: Path) -> Dict[str, Any]:
    with path.open("r", encoding="utf-8") as f:
        return json.load(f)


def check_directory_against_manifest(directory: Path, manifest_path: Path) -> CheckResult:
    manifest = load_json(manifest_path)
    expected_files: Dict[str, Dict[str, Any]] = manifest.get("files", {})

    current_files: Dict[str, str] = {}
    for file_path in iter_files(directory.resolve(), exclude_names={manifest_path.name}):
        rel_path = file_path.relative_to(directory.resolve()).as_posix()
        current_files[rel_path] = sha256_file(file_path)

    modified: List[str] = []
    missing: List[str] = []
    new: List[str] = []
    unchanged: List[str] = []

    for rel_path, metadata in expected_files.items():
        expected_hash = metadata.get("sha256")
        current_hash = current_files.get(rel_path)
        if current_hash is None:
            missing.append(rel_path)
        elif current_hash != expected_hash:
            modified.append(rel_path)
        else:
            unchanged.append(rel_path)

    for rel_path in current_files:
        if rel_path not in expected_files:
            new.append(rel_path)

    return CheckResult(
        modified=sorted(modified),
        missing=sorted(missing),
        new=sorted(new),
        unchanged=sorted(unchanged),
    )


def load_private_key(private_key_path: Path, password: str | None = None):
    data = private_key_path.read_bytes()
    pw = password.encode("utf-8") if password else None
    return serialization.load_pem_private_key(data, password=pw)


def load_public_key(public_key_path: Path):
    data = public_key_path.read_bytes()
    return serialization.load_pem_public_key(data)


def generate_keys(private_key_path: Path, public_key_path: Path, password: str | None = None) -> None:
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    public_key = private_key.public_key()

    encryption = BestAvailableEncryption(password.encode("utf-8")) if password else NoEncryption()

    private_bytes = private_key.private_bytes(
        encoding=Encoding.PEM,
        format=PrivateFormat.PKCS8,
        encryption_algorithm=encryption,
    )
    public_bytes = public_key.public_bytes(
        encoding=Encoding.PEM,
        format=PublicFormat.SubjectPublicKeyInfo,
    )

    private_key_path.write_bytes(private_bytes)
    public_key_path.write_bytes(public_bytes)


def sign_manifest(manifest_path: Path, private_key_path: Path, signature_path: Path, password: str | None = None) -> str:
    private_key = load_private_key(private_key_path, password=password)
    manifest_bytes = manifest_path.read_bytes()
    manifest_digest = sha256_bytes(manifest_bytes)

    signature = private_key.sign(
        manifest_digest,
        padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH),
        hashes.SHA256(),
    )
    signature_path.write_bytes(signature)
    return base64.b64encode(manifest_digest).decode("ascii")


@dataclass
class VerificationResult:
    signature_valid: bool
    manifest_hash_b64: str
    integrity_result: CheckResult | None

    @property
    def ok(self) -> bool:
        return self.signature_valid and (self.integrity_result.ok if self.integrity_result else True)


def verify_signature(
    manifest_path: Path,
    signature_path: Path,
    public_key_path: Path,
    directory: Path | None = None,
) -> VerificationResult:
    public_key = load_public_key(public_key_path)
    manifest_bytes = manifest_path.read_bytes()
    manifest_digest = sha256_bytes(manifest_bytes)
    signature = signature_path.read_bytes()

    signature_valid = False
    try:
        public_key.verify(
            signature,
            manifest_digest,
            padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH),
            hashes.SHA256(),
        )
        signature_valid = True
    except InvalidSignature:
        signature_valid = False

    integrity_result = None
    if directory is not None:
        integrity_result = check_directory_against_manifest(directory, manifest_path)

    return VerificationResult(
        signature_valid=signature_valid,
        manifest_hash_b64=base64.b64encode(manifest_digest).decode("ascii"),
        integrity_result=integrity_result,
    )


def print_check_result(result: CheckResult) -> None:
    if result.ok:
        print("[OK] No unauthorized modifications detected.")
        print(f"Unchanged files: {len(result.unchanged)}")
        return

    print("[WARNING] Changes detected!")
    if result.modified:
        print("Modified files:")
        for item in result.modified:
            print(f"  - {item}")
    if result.missing:
        print("Missing files:")
        for item in result.missing:
            print(f"  - {item}")
    if result.new:
        print("New unexpected files:")
        for item in result.new:
            print(f"  - {item}")
    print(f"Unchanged files: {len(result.unchanged)}")


def require_exists(path: Path, description: str) -> None:
    if not path.exists():
        print(f"Error: {description} not found: {path}", file=sys.stderr)
        sys.exit(1)


def cmd_hash(args: argparse.Namespace) -> None:
    file_path = Path(args.file)
    require_exists(file_path, "File")
    print(sha256_file(file_path))


def cmd_manifest(args: argparse.Namespace) -> None:
    directory = Path(args.directory)
    if not directory.is_dir():
        print(f"Error: Directory not found: {directory}", file=sys.stderr)
        sys.exit(1)

    exclude_names = set(args.exclude or [])
    exclude_names.add(Path(args.output).name)
    manifest = build_manifest(directory, exclude_names=exclude_names)
    output_path = Path(args.output)
    save_json(manifest, output_path)
    print(f"Manifest created: {output_path}")
    print(f"Files indexed: {manifest['file_count']}")


def cmd_check(args: argparse.Namespace) -> None:
    directory = Path(args.directory)
    manifest_path = Path(args.manifest)
    require_exists(manifest_path, "Manifest")
    if not directory.is_dir():
        print(f"Error: Directory not found: {directory}", file=sys.stderr)
        sys.exit(1)

    result = check_directory_against_manifest(directory, manifest_path)
    print_check_result(result)
    if not result.ok:
        sys.exit(2)


def cmd_generate_keys(args: argparse.Namespace) -> None:
    private_path = Path(args.private_key)
    public_path = Path(args.public_key)
    generate_keys(private_path, public_path, password=args.password)
    print(f"Private key saved to: {private_path}")
    print(f"Public key saved to: {public_path}")


def cmd_sign(args: argparse.Namespace) -> None:
    manifest_path = Path(args.manifest)
    private_path = Path(args.private_key)
    signature_path = Path(args.signature)
    require_exists(manifest_path, "Manifest")
    require_exists(private_path, "Private key")

    manifest_hash_b64 = sign_manifest(manifest_path, private_path, signature_path, password=args.password)
    print(f"Signature saved to: {signature_path}")
    print(f"Signed SHA-256(metadata.json): {manifest_hash_b64}")


def cmd_verify(args: argparse.Namespace) -> None:
    manifest_path = Path(args.manifest)
    signature_path = Path(args.signature)
    public_path = Path(args.public_key)
    require_exists(manifest_path, "Manifest")
    require_exists(signature_path, "Signature")
    require_exists(public_path, "Public key")

    directory = Path(args.directory) if args.directory else None
    if directory is not None and not directory.is_dir():
        print(f"Error: Directory not found: {directory}", file=sys.stderr)
        sys.exit(1)

    result = verify_signature(manifest_path, signature_path, public_path, directory)

    print(f"Computed SHA-256(metadata.json): {result.manifest_hash_b64}")
    if result.signature_valid:
        print("[OK] Signature is valid. The manifest came from the sender and was not altered after signing.")
    else:
        print("[FAILED] Signature verification failed.")

    if result.integrity_result is not None:
        print()
        print("Directory integrity check:")
        print_check_result(result.integrity_result)

    if not result.ok:
        sys.exit(3)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="trustverify",
        description="TrustVerify - file integrity and RSA digital signature verification.",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    hash_parser = subparsers.add_parser("hash", help="Generate SHA-256 hash for a file")
    hash_parser.add_argument("file", help="Path to file")
    hash_parser.set_defaults(func=cmd_hash)

    manifest_parser = subparsers.add_parser("manifest", help="Generate metadata.json for a directory")
    manifest_parser.add_argument("directory", help="Directory to scan")
    manifest_parser.add_argument("-o", "--output", default=MANIFEST_DEFAULT, help="Output metadata file path")
    manifest_parser.add_argument(
        "--exclude",
        nargs="*",
        default=[SIGNATURE_DEFAULT, PRIVATE_DEFAULT, PUBLIC_DEFAULT],
        help="File names to exclude from the manifest",
    )
    manifest_parser.set_defaults(func=cmd_manifest)

    check_parser = subparsers.add_parser("check", help="Compare current files against metadata.json")
    check_parser.add_argument("directory", help="Directory to verify")
    check_parser.add_argument("-m", "--manifest", default=MANIFEST_DEFAULT, help="Path to metadata.json")
    check_parser.set_defaults(func=cmd_check)

    keys_parser = subparsers.add_parser("generate-keys", help="Generate RSA private/public key pair")
    keys_parser.add_argument("--private-key", default=PRIVATE_DEFAULT, help="Output private key path")
    keys_parser.add_argument("--public-key", default=PUBLIC_DEFAULT, help="Output public key path")
    keys_parser.add_argument("--password", help="Optional password for encrypting the private key")
    keys_parser.set_defaults(func=cmd_generate_keys)

    sign_parser = subparsers.add_parser("sign", help="Sign metadata.json using private key")
    sign_parser.add_argument("-m", "--manifest", default=MANIFEST_DEFAULT, help="Path to metadata.json")
    sign_parser.add_argument("--private-key", default=PRIVATE_DEFAULT, help="Path to private key")
    sign_parser.add_argument("-s", "--signature", default=SIGNATURE_DEFAULT, help="Output signature path")
    sign_parser.add_argument("--password", help="Password for encrypted private key")
    sign_parser.set_defaults(func=cmd_sign)

    verify_parser = subparsers.add_parser("verify", help="Verify signature and optionally verify directory contents")
    verify_parser.add_argument("-m", "--manifest", default=MANIFEST_DEFAULT, help="Path to metadata.json")
    verify_parser.add_argument("-s", "--signature", default=SIGNATURE_DEFAULT, help="Path to signature file")
    verify_parser.add_argument("--public-key", default=PUBLIC_DEFAULT, help="Path to public key")
    verify_parser.add_argument(
        "-d",
        "--directory",
        help="Optional directory to also compare against the manifest",
    )
    verify_parser.set_defaults(func=cmd_verify)

    return parser


def main() -> None:
    parser = build_parser()
    args = parser.parse_args()
    args.func(args)


if __name__ == "__main__":
    main()
