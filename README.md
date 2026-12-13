# pqc
postquantumframework
 PQ Secure File Sharing

A new research application for comparing classical and post-quantum signatures and demonstrating authenticated file sharing. The standalone project lives in this folder and does not depend on a pre-existing repository.

## Implemented

- Streaming SHA-256 and SHA-512 for messages, streams, and files, plus constant-time digest comparison.
- FIPS 205 `SLH-DSA-SHA2-128s` using the maintained `pqcrypto` package (not a home-grown primitive or a SPHINCS+ alias).
- Signature service registry for SLH-DSA, ML-DSA-44/65/87, Ed25519, and RSA-PSS.
- RSA-OAEP, X25519, ML-KEM-768/1024, and hybrid X25519+ML-KEM-768/1024 AES-key establishment, including multi-recipient envelopes.
- AES-256-GCM file encryption with HKDF-SHA256/AES-KW for KEM-derived wrapping keys.
- Canonical JSON manifest, optional detached sidecar signature, ciphertext digest and signed plaintext digest.
- Verification requires a signer fingerprint provided independently by the caller. Invalid signatures are rejected before key recovery and decryption.
- File-backed key metadata registry, key rotation with old key versions retained, signer fingerprint pinning, and key-agreement preference negotiation.
- CLI, FastAPI endpoints, Streamlit demonstration, test suite, and measured benchmark runner.

## Install and run

```sh
cd /Users/vinay/Documents/Codex/PQ-Secure-File-Sharing
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
python -m pip install -e .
streamlit run app.py
uvicorn pqshare.api:app --reload
```

## CLI demonstrations

```sh
pqshare hash ./document.pdf --algorithm sha256
pqshare verify-integrity ./document.pdf <trusted-hex-digest>
pqshare recipient-keys recipient-private.pem recipient-public.pem --algorithm HYBRID-X25519-ML-KEM-768
pqshare signing-keys signer-private.bin signer-public.bin --algorithm SLH-DSA-SHA2-128s
pqshare encrypt-file ./document.pdf recipient-public.bin document.pqshare --key-algorithm HYBRID-X25519-ML-KEM-768 \
  --signer-algorithm SLH-DSA-SHA2-128s --signer-private-key signer-private.bin --signer-public-key signer-public.bin
pqshare decrypt-file document.pqshare recipient-private.bin restored.pdf --trusted-fingerprint <out-of-band-fingerprint>
```

Add recipients with repeated `--additional-recipient ML-KEM-768=recipient-2.public`; each recipient receives a separate encapsulation of the same random AES file key.

`pqshare sign-file` and `pqshare verify-file-signature` support detached signatures on standalone files. Keep signing private keys secret. Share and confirm public-key fingerprints over an authenticated channel.

## Security model

Hashing maps content to a fixed-length digest; it neither encrypts nor authenticates a sender. A digest is only useful for integrity when the expected value comes from a trusted source. A MAC authenticates with a shared secret. A digital signature verifies a message using a public key and can bind it to a signer identity only when that key is trusted.

AES-GCM encrypts the file and authenticates ciphertext plus the fixed associated data `PQSHARE-v1`. The signed canonical manifest covers algorithm identifiers, envelope version, ciphertext SHA-256, plaintext SHA-256, plaintext size, and artifact name. The GCM tag protects the ciphertext under the recovered AES key; the signature authenticates the manifest under the signer's key. The sidecar public key is not trusted by itself. The recipient must validate the fingerprint out of band. Unsigned legacy v1 artifacts can be decrypted; they do not gain sender authentication or an independently trusted plaintext digest.

SHA-256 processes padded message blocks through a compression function to produce a 256-bit digest; SHA-512 produces a 512-bit digest. File integrity means checking that current bytes produce the digest recorded by a trusted party. Hashing is not encryption: it is one-way and does not conceal the input. A signature signs a canonical message or digest and can prove that a holder of the corresponding private key authorized it; identity still depends on trust in the public key.

SLH-DSA is a stateless hash-based signature scheme built from FORS, XMSS, and WOTS+ structures and standardized in NIST FIPS 205. ML-DSA (FIPS 204) is lattice-based and generally has smaller signatures; SLH-DSA uses hash-function assumptions and produces larger signatures. SHA-256 alone is just a hash; SLH-DSA uses hash functions as components in a public-key signing construction. Ed25519 and RSA-PSS are classical and are not considered post-quantum.

ML-KEM (FIPS 203) lets a sender encapsulate a shared secret to a recipient public key. X25519 derives a shared secret from an ephemeral and recipient public key. The hybrid mode combines X25519 and ML-KEM shared secrets before HKDF key derivation, so the design aims to retain confidentiality if either component remains secure. RSA-OAEP remains available for the classical baseline. These are evaluated for key establishment, while the signatures are evaluated separately.

## Benchmarking

Run `python benchmarks/run_benchmarks.py`. It performs five trials per signature algorithm with a fixed 41 KiB signing payload and five trials per key-establishment algorithm for wrapping one 32-byte AES key. It records median key-generation, signing, verification, encapsulation and decapsulation times plus encoded key/signature sizes. It also hashes and verifies a 41 MiB file. CSV files, Markdown summary tables, and SVG comparison charts contain measured results under `benchmarks/results/`. Results are machine- and load-dependent measurements, not theoretical guarantees.

## Limitations

- Research demonstration, not a production audited system. Protect private keys, pin dependencies, and review cryptographic backend assurance before deployment.
- The envelope implementation reads the file into memory to use the one-shot AES-GCM API; file hashing itself is streaming. Very large file encryption should use a chunked authenticated container format.
- Key rotation and local storage adapters are research-grade file-backed implementations. Cloud provider adapters, access-control policy, and production certificate issuance are not included.
- The API is intended for local demonstrations. Do not expose arbitrary-path endpoints to untrusted clients.
