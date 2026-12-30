# Trusted SEV-SNP firmware

Every `.fd` file in this directory is a verifier trust root for portable
SEV-SNP measurement policies, like the TDX firmware in [`../ovmf`](../ovmf).
The files must be built from `OvmfPkg/AmdSev/AmdSevX64.dsc`, because only that
build checks the image against the hashes in the launch measurement.

There is no trusted build yet. Until one is added, portable policies match no
SEV-SNP guest. Tests with other firmware need a policy with an explicit
`launch_digest`, from `attest measure snp`.
