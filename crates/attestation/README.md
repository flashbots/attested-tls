# attestation

Attestation generation and verification for confidential VMs, plus measurement
policy handling.

This crate provides:

- Attestation type detection (`none`, `dcap-tdx`, `gcp-tdx`, and `sev-snp`)
- Attestation generation and verification for DCAP and SEV-SNP
- Parsing and evaluation of measurement policies

## Verification results

When an attestation is present, `AttestationVerifier::verify_attestation` and
`AttestationVerifier::verify_attestation_sync` return a `VerifiedAttestation`
containing the `ExpectedMeasurements` value from the policy record that
accepted it. This is the matched policy value, not the raw register values
extracted from the quote. For example, verification against a portable policy
returns `ExpectedMeasurements::Image`, while an allow-any DCAP policy returns
`ExpectedMeasurements::Dcap` with an empty register map. Successful
verification without attestation returns `None`.

`VerifiedAttestation` also carries an `EndorsementSnapshot`: the DCAP
collateral bundle the verification consumed and the instant its freshness
checks were evaluated at. Archived beside the evidence, it lets
`AttestationVerifier::verify_attestation_archived` reproduce the verdict later,
for a relying party that must reach the same answer as an earlier one, such as
a node replaying a log whose state depended on that verdict, or a third party
re-checking published evidence without trusting whoever verified it first. It
says whether the evidence was valid when first verified, not whether the
platform is trustworthy now: collateral that has since expired or been revoked
still passes. GCP evidence is not supported: its provenance registry is
unsigned and mutable, so a replay cannot reproduce that check.

Matched expected measurements can be transported in an HTTP header using
`ExpectedMeasurements::to_header_format` and reconstructed with
`ExpectedMeasurements::from_header_format`. See
[Expected measurement header format](#expected-measurement-header-format).

## Runtime Requirements

Verification uses the [`pccs`](../pccs) crate to fetch DCAP collateral and,
depending on the selected cache policy, cache and refresh it. Asynchronous
verification requires a Tokio runtime. Constructing an `AttestationVerifier`
with the `Prewarmed` policy also requires an active runtime because pre-warming
starts immediately; constructing it with the `Passthrough` or `OnDemand`
policy does not itself spawn a task.

Synchronous verification requires a cached policy (`OnDemand` or `Prewarmed`)
with the required collateral already cached. Cache misses and expired entries
may start Tokio-backed background refresh tasks. `Passthrough` cannot be used
for synchronous verification because fetching collateral requires
asynchronous I/O.

## DCAP collateral configuration

Every `AttestationVerifier` has an independent collateral source and cache
policy configured through `AttestationVerifierBuilder::with_collateral_source`
and `AttestationVerifierBuilder::with_cache_policy`. The default is anonymous
Intel PCS with `CachePolicy::Passthrough`.

- `Passthrough` keeps no internal cache and fetches collateral from the
  configured endpoint for every asynchronous verification.
- `OnDemand` starts with an empty internal cache and fetches collateral on
  demand.
- `Prewarmed` immediately starts discovering and caching available TDX
  collateral, then refreshes cached entries before expiry.

Use `CollateralSource::IntelPcs` with an optional subscription key, or
`CollateralSource::Pccs` with the URL of a compatible service.
`AttestationVerifierBuilder::with_intel_pcs_subscription_key` and
`AttestationVerifierBuilder::with_pccs_url` provide shortcuts for these common
configurations.

`AttestationVerifier::ready()` waits for initial work only with `Prewarmed`.
It returns immediately for `Passthrough` and `OnDemand`. A successful
return with either policy does not mean later verification will avoid fetching
collateral. With `Prewarmed` it means pre-warm bootstrap completed, but
individual collateral fetches can still have failed.

## Feature flags

### `mock`

Enables mock quote support via the local `mock-tdx` crate for tests and
development on non-TDX hardware.

In mock builds, `CachePolicy::Passthrough` uses embedded mock collateral rather
than making an external request. `CachePolicy::OnDemand` and
`CachePolicy::Prewarmed` can be pointed at a local mock PCCS when testing cache
behavior.

Do not use in production. Disabled by default.

## Attestation Types

These are the attestation type names used in the measurements file.

- `none` - No attestation provided
- `gcp-tdx` - DCAP TDX on Google Cloud Platform
- `dcap-tdx` - DCAP TDX (platform not specified)
- `sev-snp` - AMD SEV-SNP on self-hosted QEMU

Local detection checks TDX interfaces and uses Google Cloud metadata to identify GCP.
Without TDX interfaces, it checks for `/dev/sev-guest`. Without either, no
attestation is selected.

In the case of attestation types `dcap-tdx` and `gcp-tdx`, a
standard DCAP attestation is generated using the `configfs-tsm` linux filesystem
interface. This means that the binary must be run with access to
`/sys/kernel/config/tsm/report` which on many systems requires sudo.  If
configfs-tsm is unavailable, quote generation via vSOCK to the QGS will be
attempted.

Alternatively, an absolute Unix socket path (`Option<PathBuf>`) can be provided
to `AttestationGenerator::new` or `new_with_detection` to outsource both quote
generation and platform metadata collection to another process. TCP/HTTP provider
URLs are no longer supported. See the [provider documentation](../attestation-provider-server/README.md)
for socket configuration and permissions.

When verifying DCAP attestations, collateral is retrieved according to the
configured collateral source and cache policy. The source defaults to Intel PCS
unless a PCCS URL is provided through the verifier builder. If outdated TCB is
used, the quote will fail to verify. For special cases where outdated TCB
should be allowed, a custom override function can be passed when verifying
which may modify collateral before it is validated against the TCB.

## Measurements File

Accepted measurements for the remote party can be specified in a JSON file
containing an array of objects, each of which specifies an accepted attestation
type and set of measurements.

This aims to match the formatting used by `cvm-reverse-proxy`.

These objects have the following fields:

- `measurement_id` - a name used to describe the entry. For example the name and
  version of the CVM OS image that these measurements correspond to.
- `attestation_type` - a string containing one of the attestation types
  (confidential computing platforms) described below.
- `measurements` - an object with fields referring to the five measurement
  registers. See [Measurement field names](#measurement-field-names).
- `dcap_image_hashes` - an alternative to `measurements` that pins the hashes
  of the boot components (UKI, kernel, initrd, cmdline, GPT disk GUID) rather
  than raw register values. The verifier reconstructs the expected RTMRs at
  check time from these hashes and platform-fetched firmware. See
  [Portable measurement policies](#portable-measurement-policies) below.

A record may set either `measurements` or `dcap_image_hashes`, not both.

Each measurement register entry supports two mutually exclusive fields:

- `expected_any` - **(recommended)** an array of hex-encoded measurement values.
  The attestation is accepted if the actual measurement matches **any** value in
  the list (OR semantics).
- `expected` - **(deprecated)** a single hex-encoded measurement value. Retained
  for backwards compatibility but `expected_any` should be preferred.

Example using `expected_any` (recommended):

```JSON
[
  {
    "measurement_id": "dcap-tdx-example",
    "attestation_type": "dcap-tdx",
    "measurements": {
      "mrtd": {
        "expected_any": [
          "47a1cc074b914df8596bad0ed13d50d561ad1effc7f7cc530ab86da7ea49ffc03e57e7da829f8cba9c629c3970505323"
        ]
      },
      "rtmr0": {
        "expected_any": [
          "da6e07866635cb34a9ffcdc26ec6622f289e625c42c39b320f29cdf1dc84390b4f89dd0b073be52ac38ca7b0a0f375bb"
        ]
      },
      "rtmr1": {
        "expected_any": [
          "a7157e7c5f932e9babac9209d4527ec9ed837b8e335a931517677fa746db51ee56062e3324e266e3f39ec26a516f4f71"
        ]
      },
      "rtmr2": {
        "expected_any": [
          "e63560e50830e22fbc9b06cdce8afe784bf111e4251256cf104050f1347cd4ad9f30da408475066575145da0b098a124"
        ]
      },
      "rtmr3": {
        "expected_any": [
          "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
        ]
      }
    }
  }
]
```

The `expected_any` field is useful when multiple measurement values should be
accepted for a register (e.g., for different versions of the firmware):

```JSON
{
  "mrtd": {
    "expected_any": [
      "47a1cc074b914df8596bad0ed13d50d561ad1effc7f7cc530ab86da7ea49ffc03e57e7da829f8cba9c629c3970505323",
      "abc123def456789012345678901234567890123456789012345678901234567890123456789012345678901234567890"
    ]
  }
}
```

<details> <summary>Legacy format using deprecated <code>expected</code>
field</summary>

The `expected` field is deprecated but still supported for backwards
compatibility:

```JSON
[
  {
    "measurement_id": "dcap-tdx-example",
    "attestation_type": "dcap-tdx",
    "measurements": {
      "mrtd": {
        "expected": "47a1cc074b914df8596bad0ed13d50d561ad1effc7f7cc530ab86da7ea49ffc03e57e7da829f8cba9c629c3970505323"
      }
    }
  }
]
```

</details>

The only mandatory field is `attestation_type`. If an attestation type is
specified with neither `measurements` nor `dcap_image_hashes`, *any*
measurements will be accepted for this attestation type. The measurements can
still be checked up-stream by the source client or target service using header
injection for example. But it is then up to external programs to reject
unacceptable measurements.

### Measurement field names

For DCAP policies, preferred field names are register names, matched
case-insensitively:

- `mrtd` - MRTD
- `rtmr0` - RTMR0
- `rtmr1` - RTMR1
- `rtmr2` - RTMR2
- `rtmr3` - RTMR3

Legacy numeric field names are still supported for backwards compatibility:

- "0" - MRTD
- "1" - RTMR0
- "2" - RTMR1
- "3" - RTMR2
- "4" - RTMR3

### Expected measurement header format

`ExpectedMeasurements::to_header_format` serializes the matched policy value
as self-describing JSON suitable for an HTTP `HeaderValue`. Hashes are
lowercase hexadecimal strings. SHA-384 DCAP values are represented as hex.

DCAP register values are arrays because a policy can accept more
than one value for each register. Header JSON uses numeric register keys:

- DCAP: `"0"` is MRTD, followed by `"1"` through `"4"` for RTMR0 through
  RTMR3.

DCAP example:

```JSON
{
  "type": "dcap",
  "measurements": {
    "0": ["<96 hex characters>"],
    "3": ["<96 hex characters>", "<96 hex characters>"]
  }
}
```

Portable image-hash example:

```JSON
{
  "type": "image",
  "measurements": {
    "uki_authenticode": "<96 hex characters>",
    "kernel_authenticode": "<96 hex characters>",
    "cmdline_hash": "<96 hex characters>",
    "initrd_hash": "<96 hex characters>",
    "gpt_disk_guid_hash": "<96 hex characters>"
  }
}
```

No-attestation example:

```JSON
{"type":"no_attestation"}
```

The actual header value is compact JSON on one line. The decoder preserves
partial register policies and every alternative value in a register's
`expected_any` list.

### Portable measurement policies

The `measurements` format above specifies register values, so any change
to platform-injected values (firmware, RAM size, disk count, ACPI tables)
changes the expected register values even when the OS image is unchanged.

The `dcap_image_hashes` alternative allows you to specify the OS image's
boot-component hashes instead, and the verifier reconstructs the expected
register values from those hashes plus platform metadata available at
attestation verification time. The same policy record then matches the same OS
images across platform variants.

This can be done with the `attest measure` CLI from
[Easy-TEE/attest](https://github.com/Easy-TEE/attest) which outputs five
hex-encoded SHA-384 values and, for images using a recent systemd EFI stub, one
additional optional value:

- `uki_authenticode` - authenticode hash of the UKI (unified kernel image)
- `kernel_authenticode` - authenticode hash of the kernel binary
- `cmdline_hash` - hash of the kernel command line
- `initrd_hash` - hash of the initramfs
- `gpt_disk_guid_hash` - hash derived from GPT partition GUIDs
- `pe_sections` - optional accumulated hash of the UKI PE sections measured by
  recent systemd EFI stubs

Example:

```JSON
[
  {
    "measurement_id": "flashbox-l1-v1.0.0",
    "attestation_type": "dcap-tdx",
    "dcap_image_hashes": {
      "uki_authenticode": "fcaceb6d87694746ba2d93a87ef4209f2a7629b7f400097b93241e80b9ec3e1e80f9a4cd8028e6a83f297ea5de8d9abc",
      "kernel_authenticode": "b6c5133268aa8b440509f3d53ee855a5cd3aeb6441eb109a9f27f14c43bce3e2383856df4af876501ceeb4c9a3b15f0c",
      "cmdline_hash": "e03b89abf354a38976537b7a9138fd312e4cbf73b61eebc44086491701b1d167b9f6cb97a922325866c93e0834723d87",
      "initrd_hash": "a5b3d4742045e7d08aa19953c35098e784826b01a84f60568fa69f1a848dafd96ec98b8df616d6142779c9b97318166b",
      "gpt_disk_guid_hash": "180bac1af9c35cc15e909623c005289539b4da2840d9c9b658fd4968ea4f03e0159402d03da1afc9035e0db30804e282"
    }
  }
]
```

#### Supported attestation types for portable measurements

Portable policies work with the `"dcap-tdx"` and `"gcp-tdx"` attestation types.
`"dcap-tdx"` accepts DCAP evidence from any platform, including GCP and
bare-metal TDX, while `"gcp-tdx"` restricts the record to GCP. For bare-metal
DCAP TDX, MRTD selects a bundled trusted OVMF firmware blob. The verifier uses
that blob and the platform metadata to reconstruct and check MRTD and RTMR0, in
addition to the image-dependent RTMR1 and RTMR2. An unknown bare-metal MRTD is
rejected. The accepted firmware assets and their provenance are documented in
[`assets/ovmf`](assets/ovmf/README.md). For GCP, the verifier instead fetches a
Google-endorsed platform firmware blob keyed by MRTD.

The JSON object emitted directly by `attest measure portable` is also accepted
as a measurement policy. Its `dcap` image hashes are converted into a generic
DCAP record. It can be supplied on its own or as an element of a policy array,
including an array mixed with records in the policy format described above:

```JSON
{
  "kind": "portable",
  "dcap": {
    "uki_authenticode": "<96 hex characters>",
    "kernel_authenticode": "<96 hex characters>",
    "cmdline_hash": "<96 hex characters>",
    "initrd_hash": "<96 hex characters>",
    "gpt_disk_guid_hash": "<96 hex characters>"
  }
}
```

If the output also has an `snp` image hash, it becomes a second record, which is
described below.

The `"kind": "dcap"` output is rejected because it only pins RTMR1 and RTMR2,
leaving the other DCAP registers
unconstrained. Use the portable output or an explicit measurement policy
instead.

### SEV-SNP

An SEV-SNP guest has one measurement, the launch digest. It covers the firmware,
the hash of the UKI, the vCPU count, the CPU model and the enabled SEV features.
The guest must boot the UKI directly (`-kernel` with `kernel-hashes=on` in QEMU).

A policy can list launch digests from `attest measure snp`:

```JSON
[
  {
    "attestation_type": "sev-snp",
    "measurements": {
      "launch_digest": { "expected": "<96 hex characters>" }
    }
  }
]
```

The output of that command is also accepted as it is. Unlike a TDX record, an
SEV-SNP record without `measurements` is an error.

The `snp` image hash in the output of `attest measure portable` accepts the image
on trusted firmware with any supported CPU model (EPYC-Milan, EPYC-Genoa and
EPYC-Turin) and up to 512 vCPUs. It requires Secure TSC, because the host
controls guest time without it. The trusted firmware is in
[`assets/ovmf-snp`](assets/ovmf-snp/README.md).

Every report must also meet these conditions, whatever the policy says:

- The report has version 3 or newer and is signed by the chip's own key (VCEK).
  Keys that belong to a cloud provider (VLEK) and hidden chip IDs are rejected.
- AMD's root key, which is compiled in, certifies the VCEK for the chip and TCB
  in the report, and AMD has not revoked the intermediate key.
- The guest policy forbids debugging and migration, and the report is from
  VMPL 0.
- The reported, committed, current and launch TCB have at least the minimum SNP
  and microcode versions for the processor in [`src/snp.rs`](src/snp.rs). Other
  processors are rejected.

The verifier fetches the VCEK and the revocation list from AMD
(`kdsintf.amd.com`) and caches both in memory.
