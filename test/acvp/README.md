# NIST ACVP vectors

Validation vectors for FIPS 203 (ML-KEM) and FIPS 204 (ML-DSA) from NIST's ACVP
server, https://github.com/usnistgov/ACVP-Server, folder `gen-val/json-files`,
commit c719d09ba78c58c8a2083f0967c23fafb2e088bc (1 December 2026).

Each file is the `internalProjection.json` of the folder with the same name, cut
down to the parameter sets pqkit uses (ML-KEM-768, ML-KEM-1024, ML-DSA-65,
ML-DSA-87). Pre-hash signature groups and the decapsulation-key check are left
out: pqkit uses neither. 460 cases remain.

These files are a work of the United States government. They are used for
testing only and are not part of the published package.
