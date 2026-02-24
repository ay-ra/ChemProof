;; ChemProof - Chemical Product Safety Compliance and Handling Attestation
;; Tokenizes chemical product data on-chain, proving regulatory safety compliance
;; and proper handling attestation throughout distribution.

;; ============================================================
;; CONSTANTS
;; ============================================================

(define-constant CONTRACT-OWNER tx-sender)

(define-constant ERR-NOT-OWNER             (err u100))
(define-constant ERR-NOT-AUTHORIZED        (err u101))
(define-constant ERR-PRODUCT-NOT-FOUND     (err u102))
(define-constant ERR-PRODUCT-EXISTS        (err u103))
(define-constant ERR-BATCH-NOT-FOUND       (err u104))
(define-constant ERR-BATCH-EXISTS          (err u105))
(define-constant ERR-INVALID-STATUS        (err u106))
(define-constant ERR-COMPLIANCE-EXPIRED    (err u107))
(define-constant ERR-NOT-INSPECTOR         (err u108))
(define-constant ERR-NOT-DISTRIBUTOR       (err u109))
(define-constant ERR-ALREADY-ATTESTED      (err u110))
(define-constant ERR-CHAIN-BROKEN          (err u111))
(define-constant ERR-INVALID-PARAM         (err u112))
(define-constant ERR-NOT-MANUFACTURER      (err u113))
(define-constant ERR-ATTESTATION-NOT-FOUND (err u114))
(define-constant ERR-BATCH-RECALLED        (err u115))
(define-constant ERR-MAX-HANDLERS          (err u116))

;; Product status codes
(define-constant STATUS-ACTIVE    u1)
(define-constant STATUS-SUSPENDED u2)
(define-constant STATUS-RECALLED  u3)
(define-constant STATUS-ARCHIVED  u4)

;; Batch status codes
(define-constant BATCH-MANUFACTURED  u1)
(define-constant BATCH-IN-TRANSIT    u2)
(define-constant BATCH-DELIVERED     u3)
(define-constant BATCH-RECALLED      u4)
(define-constant BATCH-DISPOSED      u5)

;; Hazard classification codes
(define-constant HAZARD-NONE       u0)
(define-constant HAZARD-FLAMMABLE  u1)
(define-constant HAZARD-CORROSIVE  u2)
(define-constant HAZARD-TOXIC      u3)
(define-constant HAZARD-OXIDIZER   u4)
(define-constant HAZARD-EXPLOSIVE  u5)
(define-constant HAZARD-BIOHAZARD  u6)

(define-constant MAX-HANDLERS-PER-BATCH u20)

;; ============================================================
;; DATA VARS
;; ============================================================

(define-data-var product-nonce uint u0)
(define-data-var batch-nonce    uint u0)

;; ============================================================
;; DATA MAPS
;; ============================================================

;; Registered manufacturers
(define-map manufacturers
  { address: principal }
  {
    name:           (string-ascii 100),
    license-id:     (string-ascii 50),
    license-expiry: uint,             ;; block height of expiry
    active:         bool,
    registered-at:  uint
  }
)

;; Registered safety inspectors / regulators
(define-map inspectors
  { address: principal }
  {
    name:          (string-ascii 100),
    agency:        (string-ascii 100),
    credential-id: (string-ascii 50),
    active:        bool,
    registered-at: uint
  }
)

;; Registered distributors / handlers
(define-map distributors
  { address: principal }
  {
    name:          (string-ascii 100),
    license-id:    (string-ascii 50),
    active:        bool,
    registered-at: uint
  }
)

;; Chemical product registry (product-id -> product data)
(define-map products
  { product-id: uint }
  {
    name:              (string-ascii 100),
    cas-number:        (string-ascii 20),   ;; CAS Registry Number
    manufacturer:      principal,
    hazard-class:      uint,
    un-number:         (string-ascii 10),   ;; UN transport classification
    status:            uint,
    created-at:        uint,
    description:       (string-ascii 256),
    storage-temp-min:  int,                 ;; Celsius
    storage-temp-max:  int,                 ;; Celsius
    requires-ppe:      bool,
    sds-hash:          (buff 32),           ;; SHA-256 hash of Safety Data Sheet
    compliance-expiry: uint                 ;; block height
  }
)

;; Compliance certifications for products
(define-map compliance-records
  { product-id: uint, compliance-id: (string-ascii 50) }
  {
    standard:         (string-ascii 100),  ;; e.g. "REACH", "GHS", "DOT", "OSHA"
    issued-by:        principal,
    issued-at:        uint,
    expiry:           uint,
    certificate-hash: (buff 32),
    valid:            bool
  }
)

;; Batch registry (batch-id -> batch data)
(define-map batches
  { batch-id: uint }
  {
    product-id:      uint,
    lot-number:      (string-ascii 50),
    quantity:        uint,
    unit:            (string-ascii 20),  ;; e.g. "kg", "L", "units"
    manufactured-at: uint,
    expiry-block:    uint,
    current-holder:  principal,
    status:          uint,
    origin-hash:     (buff 32),          ;; hash of manufacturing origin docs
    handler-count:   uint
  }
)

;; Custody chain - ordered list of handlers per batch
(define-map batch-handlers
  { batch-id: uint, index: uint }
  {
    handler:        principal,
    handler-type:   (string-ascii 20),  ;; "manufacturer", "distributor", "end-user"
    received-at:    uint,
    transferred-at: uint,
    notes-hash:     (buff 32)           ;; hash of handling notes / bill of lading
  }
)

;; Handling attestations per batch per handler
(define-map handling-attestations
  { batch-id: uint, attester: principal }
  {
    attested-at:       uint,
    storage-compliant: bool,
    ppe-used:          bool,
    no-contamination:  bool,
    temp-in-range:     bool,
    incident-reported: bool,
    notes-hash:        (buff 32),
    inspector:         (optional principal)  ;; optional independent inspector
  }
)

;; Inspector sign-offs on attestations
(define-map inspector-signoffs
  { batch-id: uint, attester: principal, inspector: principal }
  {
    signed-at:  uint,
    approved:   bool,
    notes-hash: (buff 32)
  }
)

;; Recall records
(define-map recall-records
  { batch-id: uint }
  {
    recalled-by: principal,
    recalled-at: uint,
    reason:      (string-ascii 256),
    severity:    uint,  ;; 1=low, 2=medium, 3=high, 4=critical
    resolved:    bool,
    resolved-at: uint
  }
)

;; ============================================================
;; PRIVATE HELPERS
;; ============================================================

(define-private (is-contract-owner)
  (is-eq tx-sender CONTRACT-OWNER)
)

(define-private (is-manufacturer (addr principal))
  (match (map-get? manufacturers { address: addr })
    m (get active m)
    false
  )
)

(define-private (is-inspector (addr principal))
  (match (map-get? inspectors { address: addr })
    i (get active i)
    false
  )
)

(define-private (is-distributor (addr principal))
  (match (map-get? distributors { address: addr })
    d (get active d)
    false
  )
)

(define-private (is-authorized-handler (addr principal))
  (or
    (is-manufacturer addr)
    (is-distributor addr)
  )
)

(define-private (product-exists (product-id uint))
  (is-some (map-get? products { product-id: product-id }))
)

(define-private (batch-exists (batch-id uint))
  (is-some (map-get? batches { batch-id: batch-id }))
)

;; ============================================================
;; ADMIN: ROLE MANAGEMENT
;; ============================================================

(define-public (register-manufacturer
    (address        principal)
    (name           (string-ascii 100))
    (license-id     (string-ascii 50))
    (license-expiry uint))
  (begin
    (asserts! (is-contract-owner) ERR-NOT-OWNER)
    (asserts! (> (len name) u0) ERR-INVALID-PARAM)
    (asserts! (> license-expiry stacks-block-height) ERR-INVALID-PARAM)
    (asserts! (is-none (map-get? manufacturers { address: address })) ERR-PRODUCT-EXISTS)
    (map-set manufacturers
      { address: address }
      {
        name:           name,
        license-id:     license-id,
        license-expiry: license-expiry,
        active:         true,
        registered-at:  stacks-block-height
      }
    )
    (ok true)
  )
)

(define-public (register-inspector
    (address       principal)
    (name          (string-ascii 100))
    (agency        (string-ascii 100))
    (credential-id (string-ascii 50)))
  (begin
    (asserts! (is-contract-owner) ERR-NOT-OWNER)
    (asserts! (> (len name) u0) ERR-INVALID-PARAM)
    (asserts! (is-none (map-get? inspectors { address: address })) ERR-PRODUCT-EXISTS)
    (map-set inspectors
      { address: address }
      {
        name:          name,
        agency:        agency,
        credential-id: credential-id,
        active:        true,
        registered-at: stacks-block-height
      }
    )
    (ok true)
  )
)

(define-public (register-distributor
    (address    principal)
    (name       (string-ascii 100))
    (license-id (string-ascii 50)))
  (begin
    (asserts! (is-contract-owner) ERR-NOT-OWNER)
    (asserts! (> (len name) u0) ERR-INVALID-PARAM)
    (asserts! (is-none (map-get? distributors { address: address })) ERR-PRODUCT-EXISTS)
    (map-set distributors
      { address: address }
      {
        name:          name,
        license-id:    license-id,
        active:        true,
        registered-at: stacks-block-height
      }
    )
    (ok true)
  )
)

(define-public (deactivate-manufacturer (address principal))
  (begin
    (asserts! (is-contract-owner) ERR-NOT-OWNER)
    (match (map-get? manufacturers { address: address })
      m (begin
          (map-set manufacturers { address: address }
            (merge m { active: false }))
          (ok true))
      ERR-NOT-AUTHORIZED
    )
  )
)

(define-public (deactivate-inspector (address principal))
  (begin
    (asserts! (is-contract-owner) ERR-NOT-OWNER)
    (match (map-get? inspectors { address: address })
      i (begin
          (map-set inspectors { address: address }
            (merge i { active: false }))
          (ok true))
      ERR-NOT-AUTHORIZED
    )
  )
)

(define-public (deactivate-distributor (address principal))
  (begin
    (asserts! (is-contract-owner) ERR-NOT-OWNER)
    (match (map-get? distributors { address: address })
      d (begin
          (map-set distributors { address: address }
            (merge d { active: false }))
          (ok true))
      ERR-NOT-AUTHORIZED
    )
  )
)

;; ============================================================
;; PRODUCT MANAGEMENT
;; ============================================================

(define-public (register-product
    (name              (string-ascii 100))
    (cas-number        (string-ascii 20))
    (hazard-class      uint)
    (un-number         (string-ascii 10))
    (description       (string-ascii 256))
    (storage-temp-min  int)
    (storage-temp-max  int)
    (requires-ppe      bool)
    (sds-hash          (buff 32))
    (compliance-expiry uint))
  (let
    (
      (new-id (+ (var-get product-nonce) u1))
    )
    (asserts! (is-manufacturer tx-sender) ERR-NOT-MANUFACTURER)
    (asserts! (> (len name) u0) ERR-INVALID-PARAM)
    (asserts! (<= hazard-class u6) ERR-INVALID-PARAM)
    (asserts! (< storage-temp-min storage-temp-max) ERR-INVALID-PARAM)
    (asserts! (> compliance-expiry stacks-block-height) ERR-INVALID-PARAM)
    ;; Validate manufacturer license is still valid
    (asserts!
      (>= (get license-expiry (unwrap! (map-get? manufacturers { address: tx-sender }) ERR-NOT-MANUFACTURER))
          stacks-block-height)
      ERR-COMPLIANCE-EXPIRED
    )
    (var-set product-nonce new-id)
    (map-set products
      { product-id: new-id }
      {
        name:              name,
        cas-number:        cas-number,
        manufacturer:      tx-sender,
        hazard-class:      hazard-class,
        un-number:         un-number,
        status:            STATUS-ACTIVE,
        created-at:        stacks-block-height,
        description:       description,
        storage-temp-min:  storage-temp-min,
        storage-temp-max:  storage-temp-max,
        requires-ppe:      requires-ppe,
        sds-hash:          sds-hash,
        compliance-expiry: compliance-expiry
      }
    )
    (ok new-id)
  )
)

(define-public (update-product-sds
    (product-id            uint)
    (new-sds-hash          (buff 32))
    (new-compliance-expiry uint))
  (let
    (
      (product (unwrap! (map-get? products { product-id: product-id }) ERR-PRODUCT-NOT-FOUND))
    )
    (asserts! (is-eq tx-sender (get manufacturer product)) ERR-NOT-AUTHORIZED)
    (asserts! (is-eq (get status product) STATUS-ACTIVE) ERR-INVALID-STATUS)
    (asserts! (> new-compliance-expiry stacks-block-height) ERR-INVALID-PARAM)
    (map-set products { product-id: product-id }
      (merge product {
        sds-hash:          new-sds-hash,
        compliance-expiry: new-compliance-expiry
      })
    )
    (ok true)
  )
)

(define-public (suspend-product (product-id uint))
  (let
    (
      (product (unwrap! (map-get? products { product-id: product-id }) ERR-PRODUCT-NOT-FOUND))
    )
    (asserts!
      (or (is-contract-owner) (is-eq tx-sender (get manufacturer product)))
      ERR-NOT-AUTHORIZED)
    (asserts! (is-eq (get status product) STATUS-ACTIVE) ERR-INVALID-STATUS)
    (map-set products { product-id: product-id }
      (merge product { status: STATUS-SUSPENDED }))
    (ok true)
  )
)

(define-public (reactivate-product (product-id uint))
  (let
    (
      (product (unwrap! (map-get? products { product-id: product-id }) ERR-PRODUCT-NOT-FOUND))
    )
    (asserts! (is-eq tx-sender (get manufacturer product)) ERR-NOT-AUTHORIZED)
    (asserts! (is-eq (get status product) STATUS-SUSPENDED) ERR-INVALID-STATUS)
    (asserts! (> (get compliance-expiry product) stacks-block-height) ERR-COMPLIANCE-EXPIRED)
    (map-set products { product-id: product-id }
      (merge product { status: STATUS-ACTIVE }))
    (ok true)
  )
)

;; ============================================================
;; COMPLIANCE RECORDS
;; ============================================================

(define-public (add-compliance-record
    (product-id       uint)
    (compliance-id    (string-ascii 50))
    (standard         (string-ascii 100))
    (expiry           uint)
    (certificate-hash (buff 32)))
  (begin
    (asserts! (is-inspector tx-sender) ERR-NOT-INSPECTOR)
    (asserts! (product-exists product-id) ERR-PRODUCT-NOT-FOUND)
    (asserts! (> expiry stacks-block-height) ERR-INVALID-PARAM)
    (asserts!
      (is-none (map-get? compliance-records { product-id: product-id, compliance-id: compliance-id }))
      ERR-BATCH-EXISTS
    )
    (map-set compliance-records
      { product-id: product-id, compliance-id: compliance-id }
      {
        standard:         standard,
        issued-by:        tx-sender,
        issued-at:        stacks-block-height,
        expiry:           expiry,
        certificate-hash: certificate-hash,
        valid:            true
      }
    )
    (ok true)
  )
)

(define-public (revoke-compliance-record
    (product-id    uint)
    (compliance-id (string-ascii 50)))
  (let
    (
      (record (unwrap!
        (map-get? compliance-records { product-id: product-id, compliance-id: compliance-id })
        ERR-BATCH-NOT-FOUND))
    )
    (asserts!
      (or (is-contract-owner) (is-eq tx-sender (get issued-by record)))
      ERR-NOT-AUTHORIZED)
    (map-set compliance-records
      { product-id: product-id, compliance-id: compliance-id }
      (merge record { valid: false }))
    (ok true)
  )
)

;; ============================================================
;; BATCH MANAGEMENT
;; ============================================================

(define-public (create-batch
    (product-id    uint)
    (lot-number    (string-ascii 50))
    (quantity      uint)
    (unit          (string-ascii 20))
    (expiry-blocks uint)
    (origin-hash   (buff 32)))
  (let
    (
      (new-id       (+ (var-get batch-nonce) u1))
      (product      (unwrap! (map-get? products { product-id: product-id }) ERR-PRODUCT-NOT-FOUND))
      (expiry-block (+ stacks-block-height expiry-blocks))
    )
    (asserts! (is-manufacturer tx-sender) ERR-NOT-MANUFACTURER)
    (asserts! (is-eq tx-sender (get manufacturer product)) ERR-NOT-AUTHORIZED)
    (asserts! (is-eq (get status product) STATUS-ACTIVE) ERR-INVALID-STATUS)
    (asserts! (> (get compliance-expiry product) stacks-block-height) ERR-COMPLIANCE-EXPIRED)
    (asserts! (> quantity u0) ERR-INVALID-PARAM)
    (asserts! (> (len lot-number) u0) ERR-INVALID-PARAM)
    (var-set batch-nonce new-id)
    (map-set batches
      { batch-id: new-id }
      {
        product-id:      product-id,
        lot-number:      lot-number,
        quantity:        quantity,
        unit:            unit,
        manufactured-at: stacks-block-height,
        expiry-block:    expiry-block,
        current-holder:  tx-sender,
        status:          BATCH-MANUFACTURED,
        origin-hash:     origin-hash,
        handler-count:   u1
      }
    )
    ;; Record manufacturer as first handler
    (map-set batch-handlers
      { batch-id: new-id, index: u0 }
      {
        handler:        tx-sender,
        handler-type:   "manufacturer",
        received-at:    stacks-block-height,
        transferred-at: u0,
        notes-hash:     origin-hash
      }
    )
    (ok new-id)
  )
)

;; Transfer custody of a batch to a distributor
(define-public (transfer-batch
    (batch-id   uint)
    (recipient  principal)
    (notes-hash (buff 32)))
  (let
    (
      (batch       (unwrap! (map-get? batches { batch-id: batch-id }) ERR-BATCH-NOT-FOUND))
      (handler-idx (get handler-count batch))
    )
    (asserts! (is-eq tx-sender (get current-holder batch)) ERR-NOT-AUTHORIZED)
    (asserts! (is-eq (get status batch) BATCH-MANUFACTURED) ERR-INVALID-STATUS)
    (asserts! (is-authorized-handler recipient) ERR-NOT-AUTHORIZED)
    (asserts! (not (is-eq tx-sender recipient)) ERR-INVALID-PARAM)
    (asserts! (< handler-idx MAX-HANDLERS-PER-BATCH) ERR-MAX-HANDLERS)
    ;; Close out current handler entry
    (match (map-get? batch-handlers { batch-id: batch-id, index: (- handler-idx u1) })
      prev-entry
        (map-set batch-handlers
          { batch-id: batch-id, index: (- handler-idx u1) }
          (merge prev-entry { transferred-at: stacks-block-height }))
      true
    )
    ;; Add new handler entry
    (map-set batch-handlers
      { batch-id: batch-id, index: handler-idx }
      {
        handler:        recipient,
        handler-type:   "distributor",
        received-at:    stacks-block-height,
        transferred-at: u0,
        notes-hash:     notes-hash
      }
    )
    ;; Update batch custody
    (map-set batches { batch-id: batch-id }
      (merge batch {
        current-holder: recipient,
        status:         BATCH-IN-TRANSIT,
        handler-count:  (+ handler-idx u1)
      })
    )
    (ok true)
  )
)

;; Mark batch as delivered by current holder
(define-public (mark-delivered (batch-id uint))
  (let
    (
      (batch (unwrap! (map-get? batches { batch-id: batch-id }) ERR-BATCH-NOT-FOUND))
    )
    (asserts! (is-eq tx-sender (get current-holder batch)) ERR-NOT-AUTHORIZED)
    (asserts! (is-eq (get status batch) BATCH-IN-TRANSIT) ERR-INVALID-STATUS)
    (map-set batches { batch-id: batch-id }
      (merge batch { status: BATCH-DELIVERED }))
    (ok true)
  )
)

;; ============================================================
;; HANDLING ATTESTATIONS
;; ============================================================

(define-public (submit-handling-attestation
    (batch-id          uint)
    (storage-compliant bool)
    (ppe-used          bool)
    (no-contamination  bool)
    (temp-in-range     bool)
    (incident-reported bool)
    (notes-hash        (buff 32))
    (inspector         (optional principal)))
  (let
    (
      (batch (unwrap! (map-get? batches { batch-id: batch-id }) ERR-BATCH-NOT-FOUND))
    )
    (asserts! (is-authorized-handler tx-sender) ERR-NOT-AUTHORIZED)
    (asserts! (is-eq tx-sender (get current-holder batch)) ERR-NOT-AUTHORIZED)
    (asserts! (not (is-eq (get status batch) BATCH-RECALLED)) ERR-BATCH-RECALLED)
    (asserts! (not (is-eq (get status batch) BATCH-DISPOSED)) ERR-INVALID-STATUS)
    (asserts!
      (is-none (map-get? handling-attestations { batch-id: batch-id, attester: tx-sender }))
      ERR-ALREADY-ATTESTED
    )
    ;; Verify optional inspector is a registered inspector
    (match inspector
      insp (asserts! (is-inspector insp) ERR-NOT-INSPECTOR)
      true
    )
    (map-set handling-attestations
      { batch-id: batch-id, attester: tx-sender }
      {
        attested-at:       stacks-block-height,
        storage-compliant: storage-compliant,
        ppe-used:          ppe-used,
        no-contamination:  no-contamination,
        temp-in-range:     temp-in-range,
        incident-reported: incident-reported,
        notes-hash:        notes-hash,
        inspector:         inspector
      }
    )
    (ok true)
  )
)

;; Inspector signs off (approves or rejects) a handling attestation
(define-public (inspector-signoff
    (batch-id   uint)
    (attester   principal)
    (approved   bool)
    (notes-hash (buff 32)))
  (let
    (
      (attestation (unwrap!
        (map-get? handling-attestations { batch-id: batch-id, attester: attester })
        ERR-ATTESTATION-NOT-FOUND))
    )
    (asserts! (is-inspector tx-sender) ERR-NOT-INSPECTOR)
    ;; Inspector must be the one named in the attestation
    (asserts!
      (is-eq (some tx-sender) (get inspector attestation))
      ERR-NOT-AUTHORIZED
    )
    (asserts!
      (is-none (map-get? inspector-signoffs
        { batch-id: batch-id, attester: attester, inspector: tx-sender }))
      ERR-ALREADY-ATTESTED
    )
    (map-set inspector-signoffs
      { batch-id: batch-id, attester: attester, inspector: tx-sender }
      {
        signed-at:  stacks-block-height,
        approved:   approved,
        notes-hash: notes-hash
      }
    )
    (ok true)
  )
)

;; ============================================================
;; RECALL MANAGEMENT
;; ============================================================

(define-public (issue-recall
    (batch-id uint)
    (reason   (string-ascii 256))
    (severity uint))
  (let
    (
      (batch   (unwrap! (map-get? batches { batch-id: batch-id }) ERR-BATCH-NOT-FOUND))
      (product (unwrap!
        (map-get? products { product-id: (get product-id batch) })
        ERR-PRODUCT-NOT-FOUND))
    )
    (asserts!
      (or
        (is-contract-owner)
        (is-inspector tx-sender)
        (is-eq tx-sender (get manufacturer product))
      )
      ERR-NOT-AUTHORIZED
    )
    (asserts! (not (is-eq (get status batch) BATCH-RECALLED)) ERR-INVALID-STATUS)
    (asserts! (and (>= severity u1) (<= severity u4)) ERR-INVALID-PARAM)
    (map-set batches { batch-id: batch-id }
      (merge batch { status: BATCH-RECALLED }))
    (map-set recall-records { batch-id: batch-id }
      {
        recalled-by: tx-sender,
        recalled-at: stacks-block-height,
        reason:      reason,
        severity:    severity,
        resolved:    false,
        resolved-at: u0
      }
    )
    (ok true)
  )
)

(define-public (resolve-recall (batch-id uint))
  (let
    (
      (batch   (unwrap! (map-get? batches { batch-id: batch-id }) ERR-BATCH-NOT-FOUND))
      (recall  (unwrap!
        (map-get? recall-records { batch-id: batch-id })
        ERR-BATCH-NOT-FOUND))
      (product (unwrap!
        (map-get? products { product-id: (get product-id batch) })
        ERR-PRODUCT-NOT-FOUND))
    )
    (asserts!
      (or
        (is-contract-owner)
        (is-eq tx-sender (get manufacturer product))
      )
      ERR-NOT-AUTHORIZED
    )
    (asserts! (is-eq (get status batch) BATCH-RECALLED) ERR-INVALID-STATUS)
    (asserts! (not (get resolved recall)) ERR-INVALID-STATUS)
    (map-set recall-records { batch-id: batch-id }
      (merge recall { resolved: true, resolved-at: stacks-block-height }))
    (map-set batches { batch-id: batch-id }
      (merge batch { status: BATCH-DISPOSED }))
    (ok true)
  )
)

;; ============================================================
;; READ-ONLY QUERIES
;; ============================================================

(define-read-only (get-product (product-id uint))
  (map-get? products { product-id: product-id })
)

(define-read-only (get-batch (batch-id uint))
  (map-get? batches { batch-id: batch-id })
)

(define-read-only (get-batch-handler (batch-id uint) (index uint))
  (map-get? batch-handlers { batch-id: batch-id, index: index })
)

(define-read-only (get-handling-attestation (batch-id uint) (attester principal))
  (map-get? handling-attestations { batch-id: batch-id, attester: attester })
)

(define-read-only (get-inspector-signoff (batch-id uint) (attester principal) (inspector principal))
  (map-get? inspector-signoffs { batch-id: batch-id, attester: attester, inspector: inspector })
)

(define-read-only (get-compliance-record (product-id uint) (compliance-id (string-ascii 50)))
  (map-get? compliance-records { product-id: product-id, compliance-id: compliance-id })
)

(define-read-only (get-recall-record (batch-id uint))
  (map-get? recall-records { batch-id: batch-id })
)

(define-read-only (get-manufacturer-info (address principal))
  (map-get? manufacturers { address: address })
)

(define-read-only (get-inspector-info (address principal))
  (map-get? inspectors { address: address })
)

(define-read-only (get-distributor-info (address principal))
  (map-get? distributors { address: address })
)

(define-read-only (get-product-count)
  (var-get product-nonce)
)

(define-read-only (get-batch-count)
  (var-get batch-nonce)
)

;; Check if a product's compliance is currently valid
(define-read-only (is-product-compliant (product-id uint))
  (match (map-get? products { product-id: product-id })
    product
      (and
        (is-eq (get status product) STATUS-ACTIVE)
        (> (get compliance-expiry product) stacks-block-height)
      )
    false
  )
)

;; Check if a batch has been attested by its current holder
(define-read-only (is-batch-attested (batch-id uint))
  (match (map-get? batches { batch-id: batch-id })
    batch
      (is-some
        (map-get? handling-attestations
          { batch-id: batch-id, attester: (get current-holder batch) }))
    false
  )
)

;; Verify complete compliance status for a batch
(define-read-only (verify-batch-compliance (batch-id uint))
  (match (map-get? batches { batch-id: batch-id })
    batch
      (let
        (
          (product-ok   (is-product-compliant (get product-id batch)))
          (not-expired  (> (get expiry-block batch) stacks-block-height))
          (not-recalled (not (is-eq (get status batch) BATCH-RECALLED)))
          (not-disposed (not (is-eq (get status batch) BATCH-DISPOSED)))
          (attested     (is-batch-attested batch-id))
        )
        (ok {
          product-compliant: product-ok,
          batch-not-expired: not-expired,
          not-recalled:      not-recalled,
          not-disposed:      not-disposed,
          holder-attested:   attested,
          fully-compliant:   (and product-ok not-expired not-recalled not-disposed attested)
        })
      )
    ERR-BATCH-NOT-FOUND
  )
)
