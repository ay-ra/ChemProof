# ChemProof

ChemProof is a Clarity smart contract deployed on the Stacks blockchain that tokenizes chemical product data on-chain, proving regulatory safety compliance and proper handling attestation throughout distribution. It creates an immutable, auditable chain of custody for hazardous and regulated chemical products from manufacturer to end recipient.

---

## Features

- **Role-based access control** for manufacturers, safety inspectors, and distributors
- **Chemical product registry** with CAS numbers, hazard classifications, UN transport codes, and Safety Data Sheet (SDS) hashes
- **Compliance record management** supporting standards such as REACH, GHS, DOT, and OSHA
- **Batch lifecycle tracking** from manufacturing through transit, delivery, recall, and disposal
- **Chain-of-custody ledger** recording every handler with timestamped transfers and bill-of-lading hashes
- **Handling attestations** confirming storage compliance, PPE usage, contamination status, and temperature adherence
- **Independent inspector sign-offs** on handling attestations
- **Recall issuance and resolution** with severity levels and on-chain reason recording
- **Batch compliance verification** returning a composite compliance status across all criteria

---

## Contract Overview

### Constants

| Constant | Value | Description |
|---|---|---|
| `STATUS-ACTIVE` | `u1` | Product is active |
| `STATUS-SUSPENDED` | `u2` | Product is suspended |
| `STATUS-RECALLED` | `u3` | Product is recalled |
| `STATUS-ARCHIVED` | `u4` | Product is archived |
| `BATCH-MANUFACTURED` | `u1` | Batch created by manufacturer |
| `BATCH-IN-TRANSIT` | `u2` | Batch transferred to distributor |
| `BATCH-DELIVERED` | `u3` | Batch marked delivered |
| `BATCH-RECALLED` | `u4` | Batch under recall |
| `BATCH-DISPOSED` | `u5` | Batch disposed after recall resolution |
| `HAZARD-NONE` through `HAZARD-BIOHAZARD` | `u0`–`u6` | GHS hazard classification codes |
| `MAX-HANDLERS-PER-BATCH` | `u20` | Maximum custody transfers per batch |

---

## Contract Functions

### Admin: Role Management

#### `register-manufacturer`
Registers a new manufacturer. Only callable by the contract owner.

| Parameter | Type | Description |
|---|---|---|
| `address` | `principal` | Stacks address of the manufacturer |
| `name` | `string-ascii 100` | Legal name of the manufacturer |
| `license-id` | `string-ascii 50` | Regulatory license identifier |
| `license-expiry` | `uint` | Block height at which the license expires |

---

#### `register-inspector`
Registers a safety inspector or regulatory agent. Only callable by the contract owner.

| Parameter | Type | Description |
|---|---|---|
| `address` | `principal` | Stacks address of the inspector |
| `name` | `string-ascii 100` | Full name of the inspector |
| `agency` | `string-ascii 100` | Regulatory agency name |
| `credential-id` | `string-ascii 50` | Inspector credential identifier |

---

#### `register-distributor`
Registers a distributor or handler. Only callable by the contract owner.

| Parameter | Type | Description |
|---|---|---|
| `address` | `principal` | Stacks address of the distributor |
| `name` | `string-ascii 100` | Legal name of the distributor |
| `license-id` | `string-ascii 50` | Distribution license identifier |

---

#### `deactivate-manufacturer`
Deactivates a registered manufacturer. Only callable by the contract owner.

| Parameter | Type | Description |
|---|---|---|
| `address` | `principal` | Address of the manufacturer to deactivate |

---

#### `deactivate-inspector`
Deactivates a registered inspector. Only callable by the contract owner.

| Parameter | Type | Description |
|---|---|---|
| `address` | `principal` | Address of the inspector to deactivate |

---

#### `deactivate-distributor`
Deactivates a registered distributor. Only callable by the contract owner.

| Parameter | Type | Description |
|---|---|---|
| `address` | `principal` | Address of the distributor to deactivate |

---

### Product Management

#### `register-product`
Registers a new chemical product. Caller must be an active manufacturer with a valid license.

| Parameter | Type | Description |
|---|---|---|
| `name` | `string-ascii 100` | Product name |
| `cas-number` | `string-ascii 20` | CAS Registry Number |
| `hazard-class` | `uint` | Hazard classification code (`u0`–`u6`) |
| `un-number` | `string-ascii 10` | UN transport classification number |
| `description` | `string-ascii 256` | Product description |
| `storage-temp-min` | `int` | Minimum storage temperature in Celsius |
| `storage-temp-max` | `int` | Maximum storage temperature in Celsius |
| `requires-ppe` | `bool` | Whether PPE is required for handling |
| `sds-hash` | `buff 32` | SHA-256 hash of the Safety Data Sheet |
| `compliance-expiry` | `uint` | Block height at which compliance expires |

Returns the new product ID as `uint`.

---

#### `update-product-sds`
Updates the Safety Data Sheet hash and compliance expiry for a product. Only callable by the product's manufacturer while the product is active.

| Parameter | Type | Description |
|---|---|---|
| `product-id` | `uint` | ID of the product to update |
| `new-sds-hash` | `buff 32` | Updated SHA-256 SDS hash |
| `new-compliance-expiry` | `uint` | Updated compliance expiry block height |

---

#### `suspend-product`
Suspends an active product. Callable by the contract owner or the product's manufacturer.

| Parameter | Type | Description |
|---|---|---|
| `product-id` | `uint` | ID of the product to suspend |

---

#### `reactivate-product`
Reactivates a suspended product. Only callable by the product's manufacturer, provided compliance has not expired.

| Parameter | Type | Description |
|---|---|---|
| `product-id` | `uint` | ID of the product to reactivate |

---

### Compliance Records

#### `add-compliance-record`
Adds a compliance certification to a product. Only callable by active inspectors.

| Parameter | Type | Description |
|---|---|---|
| `product-id` | `uint` | Target product ID |
| `compliance-id` | `string-ascii 50` | Unique compliance record identifier |
| `standard` | `string-ascii 100` | Compliance standard (e.g., `REACH`, `GHS`, `DOT`) |
| `expiry` | `uint` | Block height at which the certificate expires |
| `certificate-hash` | `buff 32` | SHA-256 hash of the compliance certificate |

---

#### `revoke-compliance-record`
Marks a compliance record as invalid. Callable by the contract owner or the inspector who issued it.

| Parameter | Type | Description |
|---|---|---|
| `product-id` | `uint` | Product ID the record belongs to |
| `compliance-id` | `string-ascii 50` | Compliance record identifier to revoke |

---

### Batch Management

#### `create-batch`
Creates a production batch for a registered product. Caller must be the product's manufacturer with a valid, unexpired compliance record.

| Parameter | Type | Description |
|---|---|---|
| `product-id` | `uint` | ID of the product being batched |
| `lot-number` | `string-ascii 50` | Manufacturer lot number |
| `quantity` | `uint` | Batch quantity |
| `unit` | `string-ascii 20` | Unit of measure (e.g., `kg`, `L`, `units`) |
| `expiry-blocks` | `uint` | Number of blocks until batch expiry |
| `origin-hash` | `buff 32` | SHA-256 hash of manufacturing origin documentation |

Returns the new batch ID as `uint`.

---

#### `transfer-batch`
Transfers custody of a batch from the current holder to a registered distributor or manufacturer. Updates the chain-of-custody ledger.

| Parameter | Type | Description |
|---|---|---|
| `batch-id` | `uint` | ID of the batch to transfer |
| `recipient` | `principal` | Address of the receiving party |
| `notes-hash` | `buff 32` | SHA-256 hash of the bill of lading or transfer notes |

---

#### `mark-delivered`
Marks an in-transit batch as delivered. Only callable by the current holder.

| Parameter | Type | Description |
|---|---|---|
| `batch-id` | `uint` | ID of the batch to mark as delivered |

---

### Handling Attestations

#### `submit-handling-attestation`
Submits a handling compliance attestation for a batch. Caller must be the current holder and an authorized handler (manufacturer or distributor). Each holder may attest only once per batch.

| Parameter | Type | Description |
|---|---|---|
| `batch-id` | `uint` | ID of the batch being attested |
| `storage-compliant` | `bool` | Confirms storage conditions were met |
| `ppe-used` | `bool` | Confirms PPE was used during handling |
| `no-contamination` | `bool` | Confirms no contamination occurred |
| `temp-in-range` | `bool` | Confirms temperature stayed within required range |
| `incident-reported` | `bool` | Indicates whether an incident was reported |
| `notes-hash` | `buff 32` | SHA-256 hash of handling notes |
| `inspector` | `(optional principal)` | Optional registered inspector for independent sign-off |

---

#### `inspector-signoff`
Allows a named inspector to approve or reject a handling attestation. The inspector must be the one specified in the original attestation.

| Parameter | Type | Description |
|---|---|---|
| `batch-id` | `uint` | ID of the batch |
| `attester` | `principal` | Address of the party who submitted the attestation |
| `approved` | `bool` | Whether the inspector approves the attestation |
| `notes-hash` | `buff 32` | SHA-256 hash of the inspector's review notes |

---

### Recall Management

#### `issue-recall`
Issues a recall for a batch. Callable by the contract owner, any active inspector, or the product's manufacturer.

| Parameter | Type | Description |
|---|---|---|
| `batch-id` | `uint` | ID of the batch to recall |
| `reason` | `string-ascii 256` | Reason for the recall |
| `severity` | `uint` | Severity level: `1` (low), `2` (medium), `3` (high), `4` (critical) |

---

#### `resolve-recall`
Resolves an active recall, marking the batch as disposed. Callable by the contract owner or the product's manufacturer.

| Parameter | Type | Description |
|---|---|---|
| `batch-id` | `uint` | ID of the recalled batch to resolve |

---

### Read-Only Queries

| Function | Parameters | Returns |
|---|---|---|
| `get-product` | `product-id: uint` | Product data or `none` |
| `get-batch` | `batch-id: uint` | Batch data or `none` |
| `get-batch-handler` | `batch-id: uint`, `index: uint` | Handler entry at given custody index or `none` |
| `get-handling-attestation` | `batch-id: uint`, `attester: principal` | Attestation record or `none` |
| `get-inspector-signoff` | `batch-id: uint`, `attester: principal`, `inspector: principal` | Sign-off record or `none` |
| `get-compliance-record` | `product-id: uint`, `compliance-id: string-ascii 50` | Compliance record or `none` |
| `get-recall-record` | `batch-id: uint` | Recall record or `none` |
| `get-manufacturer-info` | `address: principal` | Manufacturer record or `none` |
| `get-inspector-info` | `address: principal` | Inspector record or `none` |
| `get-distributor-info` | `address: principal` | Distributor record or `none` |
| `get-product-count` | — | Total number of registered products |
| `get-batch-count` | — | Total number of created batches |
| `is-product-compliant` | `product-id: uint` | `true` if product is active and compliance has not expired |
| `is-batch-attested` | `batch-id: uint` | `true` if the current holder has submitted an attestation |
| `verify-batch-compliance` | `batch-id: uint` | Composite compliance report with fields: `product-compliant`, `batch-not-expired`, `not-recalled`, `not-disposed`, `holder-attested`, `fully-compliant` |

---

## Error Codes

| Code | Constant | Description |
|---|---|---|
| `u100` | `ERR-NOT-OWNER` | Caller is not the contract owner |
| `u101` | `ERR-NOT-AUTHORIZED` | Caller lacks permission for this action |
| `u102` | `ERR-PRODUCT-NOT-FOUND` | Product ID does not exist |
| `u103` | `ERR-PRODUCT-EXISTS` | Product or role already registered |
| `u104` | `ERR-BATCH-NOT-FOUND` | Batch ID does not exist |
| `u105` | `ERR-BATCH-EXISTS` | Compliance record already exists |
| `u106` | `ERR-INVALID-STATUS` | Operation is not valid for the current status |
| `u107` | `ERR-COMPLIANCE-EXPIRED` | Compliance or license has expired |
| `u108` | `ERR-NOT-INSPECTOR` | Caller is not a registered inspector |
| `u109` | `ERR-NOT-DISTRIBUTOR` | Caller is not a registered distributor |
| `u110` | `ERR-ALREADY-ATTESTED` | Attestation or sign-off already exists |
| `u111` | `ERR-CHAIN-BROKEN` | Custody chain integrity violation |
| `u112` | `ERR-INVALID-PARAM` | A parameter value is invalid |
| `u113` | `ERR-NOT-MANUFACTURER` | Caller is not a registered manufacturer |
| `u114` | `ERR-ATTESTATION-NOT-FOUND` | Attestation record does not exist |
| `u115` | `ERR-BATCH-RECALLED` | Batch is under recall |
| `u116` | `ERR-MAX-HANDLERS` | Batch has reached the maximum handler limit |

---

## Installation

### Prerequisites

- [Clarinet](https://github.com/hirosystems/clarinet) v2.0 or later
- [Node.js](https://nodejs.org/) v18 or later (for testing scripts)
- [Stacks CLI](https://docs.hiro.so/get-started/install-stacks-cli) (for mainnet/testnet deployment)

### Setup

Clone the repository and install Clarinet:

```bash
git clone https://github.com/your-org/chemproof
cd chemproof
```

If Clarinet is not installed, follow the [official installation guide](https://docs.hiro.so/clarinet/getting-started).

Initialize the project if starting fresh:

```bash
clarinet new chemproof
cd chemproof
```

Place `chemproof.clar` in the `contracts/` directory, then register it in `Clarinet.toml`:

```toml
[contracts.chemproof]
path = "contracts/chemproof.clar"
```

### Run Tests

```bash
clarinet test
```

### Launch Local Console

```bash
clarinet console
```

---

## Deployment

### Testnet

1. Ensure you have a funded testnet wallet. Request STX from the [Stacks testnet faucet](https://explorer.hiro.so/sandbox/faucet?chain=testnet).

2. Configure your deployer account in `settings/Testnet.toml`:

```toml
[accounts.deployer]
mnemonic = "your twelve word mnemonic phrase here"
```

3. Deploy with Clarinet:

```bash
clarinet deployments apply --testnet
```

4. Confirm the deployment on the [Stacks Testnet Explorer](https://explorer.hiro.so/?chain=testnet).

### Mainnet

1. Ensure your deployer wallet holds sufficient STX to cover transaction fees.

2. Configure your deployer account in `settings/Mainnet.toml`:

```toml
[accounts.deployer]
mnemonic = "your twelve word mnemonic phrase here"
```

3. Generate a deployment plan:

```bash
clarinet deployments generate --mainnet
```

4. Review the generated plan in `deployments/`, then apply:

```bash
clarinet deployments apply --mainnet
```

5. Confirm the contract on the [Stacks Mainnet Explorer](https://explorer.hiro.so/).

---

## Usage Flow

The following sequence describes a typical end-to-end lifecycle:

1. **Contract owner** registers a manufacturer, one or more inspectors, and one or more distributors using the role management functions.
2. **Manufacturer** calls `register-product` to create an on-chain product record with its SDS hash and compliance expiry.
3. **Inspector** calls `add-compliance-record` to attach a compliance certificate to the product.
4. **Manufacturer** calls `create-batch` to produce a batch, becoming the first custody holder.
5. **Manufacturer** calls `submit-handling-attestation` to attest to proper handling, optionally naming an inspector.
6. **Manufacturer** calls `transfer-batch` to hand custody to a distributor.
7. **Distributor** calls `submit-handling-attestation` upon receipt.
8. **Inspector** (if named) calls `inspector-signoff` to approve or reject the attestation.
9. **Distributor** calls `mark-delivered` when the batch reaches its destination.
10. Any authorized party calls `verify-batch-compliance` at any point to retrieve a full compliance status report.
11. In the event of an issue, an authorized party calls `issue-recall`, and the manufacturer or owner calls `resolve-recall` once addressed.

---

## License

MIT