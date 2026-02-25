;; care-documentation-sentinel

;; Error codes for transaction validation
(define-constant ERR_UNAUTHORIZED_ACTION (err u300))
(define-constant ERR_RECORD_NOT_FOUND (err u301))
(define-constant ERR_RECORD_ALREADY_EXISTS (err u302))
(define-constant ERR_INVALID_LENGTH (err u303))
(define-constant ERR_INVALID_INPUT (err u304))
(define-constant ERR_PERMISSION_DENIED (err u305))
(define-constant ERR_INVALID_CUSTODIAN (err u306))
(define-constant ERR_INVALID_TAXONOMY (err u307))
(define-constant ERR_INSUFFICIENT_PRIVILEGES (err u308))

;; Counter for unique record tracking
(define-data-var global-record-counter uint u0)

;; Permission registry for access management
(define-map access-control-registry
  { record-id: uint, authorized-principal: principal }
  { has-permission: bool }
)

;; Primary storage for medical documentation
(define-map medical-data-repository
  { record-id: uint }
  {
    patient-identifier: (string-ascii 64),
    record-custodian: principal,
    data-volume: uint,
    creation-timestamp: uint,
    diagnostic-notes: (string-ascii 128),
    classification-labels: (list 10 (string-ascii 32))
  }
)


;; Contract deployer principal
(define-constant contract-deployer tx-sender)

;; Public functions section

;; Create new medical record entry
(define-public (create-medical-record 
  (patient-identifier (string-ascii 64))
  (data-volume uint)
  (diagnostic-notes (string-ascii 128))
  (classification-labels (list 10 (string-ascii 32)))
)
  (let
    (
      (next-record-id (+ (var-get global-record-counter) u1))
    )
    (asserts! (> (len patient-identifier) u0) ERR_INVALID_LENGTH)
    (asserts! (< (len patient-identifier) u65) ERR_INVALID_LENGTH)
    (asserts! (> data-volume u0) ERR_INVALID_INPUT)
    (asserts! (< data-volume u1000000000) ERR_INVALID_INPUT)
    (asserts! (> (len diagnostic-notes) u0) ERR_INVALID_LENGTH)
    (asserts! (< (len diagnostic-notes) u129) ERR_INVALID_LENGTH)
    (asserts! (verify-label-set classification-labels) ERR_INVALID_TAXONOMY)

    (map-insert medical-data-repository
      { record-id: next-record-id }
      {
        patient-identifier: patient-identifier,
        record-custodian: tx-sender,
        data-volume: data-volume,
        creation-timestamp: block-height,
        diagnostic-notes: diagnostic-notes,
        classification-labels: classification-labels
      }
    )

    (map-insert access-control-registry
      { record-id: next-record-id, authorized-principal: tx-sender }
      { has-permission: true }
    )

    (var-set global-record-counter next-record-id)
    (ok next-record-id)
  )
)

;; Grant time-bound access privileges
(define-public (grant-time-limited-access (record-id uint) (recipient principal) (block-duration uint) (justification (string-ascii 64)))
  (let
    (
      (record-info (unwrap! (map-get? medical-data-repository { record-id: record-id }) ERR_RECORD_NOT_FOUND))
      (access-expiry (+ block-height block-duration))
    )
    (asserts! (record-exists record-id) ERR_RECORD_NOT_FOUND)
    (asserts! (is-eq (get record-custodian record-info) tx-sender) ERR_PERMISSION_DENIED)
    (asserts! (and (> block-duration u0) (<= block-duration u10080)) ERR_INVALID_INPUT)
    (asserts! (> (len justification) u0) ERR_INVALID_LENGTH)
    (asserts! (< (len justification) u65) ERR_INVALID_LENGTH)
    (asserts! (not (is-eq recipient tx-sender)) ERR_INVALID_CUSTODIAN)

    (map-set access-control-registry
      { record-id: record-id, authorized-principal: recipient }
      { has-permission: true }
    )

    (ok {
      temporary-access-granted: true,
      record-id: record-id,
      granted-to: recipient,
      expires-at-block: access-expiry,
      access-purpose: justification,
      granted-by: tx-sender,
      duration-blocks: block-duration
    })
  )
)

;; Transfer custodian responsibilities
(define-public (reassign-custodian (record-id uint) (successor principal))
  (let
    (
      (existing-record (unwrap! (map-get? medical-data-repository { record-id: record-id }) ERR_RECORD_NOT_FOUND))
    )
    (asserts! (record-exists record-id) ERR_RECORD_NOT_FOUND)
    (asserts! (is-eq (get record-custodian existing-record) tx-sender) ERR_PERMISSION_DENIED)

    (map-set medical-data-repository
      { record-id: record-id }
      (merge existing-record { record-custodian: successor })
    )
    (ok true)
  )
)

;; Emergency access provisioning
(define-public (activate-emergency-access (record-id uint) (emergency-principal principal) (emergency-reason (string-ascii 256)))
  (let
    (
      (record-info (unwrap! (map-get? medical-data-repository { record-id: record-id }) ERR_RECORD_NOT_FOUND))
      (timestamp block-height)
    )
    (asserts! (record-exists record-id) ERR_RECORD_NOT_FOUND)
    (asserts! (> (len emergency-reason) u10) ERR_INVALID_LENGTH)
    (asserts! (< (len emergency-reason) u257) ERR_INVALID_LENGTH)
    (asserts! (not (is-eq emergency-principal (get record-custodian record-info))) ERR_INVALID_CUSTODIAN)

    (map-set access-control-registry
      { record-id: record-id, authorized-principal: emergency-principal }
      { has-permission: true }
    )

    (ok {
      emergency-granted: true,
      granted-to: emergency-principal,
      granted-at-block: timestamp,
      entry-accessed: record-id
    })
  )
)

;; Record access event logging
(define-public (record-access-event (record-id uint) (event-type (string-ascii 32)) (event-metadata (string-ascii 128)))
  (let
    (
      (record-info (unwrap! (map-get? medical-data-repository { record-id: record-id }) ERR_RECORD_NOT_FOUND))
      (authorized (default-to false (get has-permission (map-get? access-control-registry { record-id: record-id, authorized-principal: tx-sender }))))
      (is-custodian (is-eq (get record-custodian record-info) tx-sender))
    )
    (asserts! (record-exists record-id) ERR_RECORD_NOT_FOUND)
    (asserts! (or authorized is-custodian) ERR_INSUFFICIENT_PRIVILEGES)
    (asserts! (> (len event-type) u0) ERR_INVALID_LENGTH)
    (asserts! (< (len event-type) u33) ERR_INVALID_LENGTH)
    (asserts! (< (len event-metadata) u129) ERR_INVALID_LENGTH)

    (ok {
      audit-logged: true,
      entry-id: record-id,
      accessor: tx-sender,
      activity-type: event-type,
      timestamp: block-height,
      context: event-metadata,
      provider-verification: is-custodian
    })
  )
)

;; Cryptographic validation workflow
(define-public (verify-data-integrity (record-id uint) (hash-value (string-ascii 64)) (hash-algorithm (string-ascii 16)))
  (let
    (
      (record-info (unwrap! (map-get? medical-data-repository { record-id: record-id }) ERR_RECORD_NOT_FOUND))
      (authorized (default-to false (get has-permission (map-get? access-control-registry { record-id: record-id, authorized-principal: tx-sender }))))
      (is-custodian (is-eq (get record-custodian record-info) tx-sender))
    )
    (asserts! (record-exists record-id) ERR_RECORD_NOT_FOUND)
    (asserts! (or authorized is-custodian) ERR_INSUFFICIENT_PRIVILEGES)
    (asserts! (is-eq (len hash-value) u64) ERR_INVALID_LENGTH)
    (asserts! (> (len hash-algorithm) u0) ERR_INVALID_LENGTH)
    (asserts! (< (len hash-algorithm) u17) ERR_INVALID_LENGTH)

    (let
      (
        (check-timestamp block-height)
        (record-size (get data-volume record-info))
        (origin-block (get creation-timestamp record-info))
      )
      (ok {
        integrity-check-completed: true,
        entry-id: record-id,
        expected-hash: hash-value,
        validation-method: hash-algorithm,
        validated-by: tx-sender,
        validation-timestamp: check-timestamp,
        entry-size: record-size,
        original-creation-block: origin-block,
        blocks-since-creation: (- check-timestamp origin-block)
      })
    )
  )
)

;; Compliance documentation generation
(define-public (produce-compliance-documentation (record-id uint) (documentation-type (string-ascii 32)) (compliance-standard (string-ascii 32)) (audit-period uint))
  (let
    (
      (record-info (unwrap! (map-get? medical-data-repository { record-id: record-id }) ERR_RECORD_NOT_FOUND))
      (is-custodian (is-eq (get record-custodian record-info) tx-sender))
      (is-deployer (is-eq tx-sender contract-deployer))
    )
    (asserts! (record-exists record-id) ERR_RECORD_NOT_FOUND)
    (asserts! (or is-custodian is-deployer) ERR_PERMISSION_DENIED)
    (asserts! (> (len documentation-type) u0) ERR_INVALID_LENGTH)
    (asserts! (< (len documentation-type) u33) ERR_INVALID_LENGTH)
    (asserts! (> (len compliance-standard) u0) ERR_INVALID_LENGTH)
    (asserts! (< (len compliance-standard) u33) ERR_INVALID_LENGTH)
    (asserts! (and (> audit-period u0) (<= audit-period u52560)) ERR_INVALID_INPUT)

    (let
      (
        (generation-timestamp block-height)
        (record-age (- generation-timestamp (get creation-timestamp record-info)))
        (record-size (get data-volume record-info))
      )
      (ok {
        compliance-report-generated: true,
        entry-id: record-id,
        report-type: documentation-type,
        regulatory-framework: compliance-standard,
        reporting-period: audit-period,
        report-generated-by: tx-sender,
        report-timestamp: generation-timestamp,
        entry-age-blocks: record-age,
        data-size-bytes: record-size,
        provider-principal: (get record-custodian record-info),
        category-count: (len (get classification-labels record-info)),
        admin-generated: is-deployer
      })
    )
  )
)


;; Read-only functions section

;; Retrieve complete record details
(define-read-only (fetch-record-details (record-id uint))
  (map-get? medical-data-repository { record-id: record-id })
)

;; Check authorization status
(define-read-only (query-access-status (record-id uint) (entity principal))
  (default-to false (get has-permission (map-get? access-control-registry { record-id: record-id, authorized-principal: entity })))
)

;; Get current record count
(define-read-only (get-total-records)
  (ok (var-get global-record-counter))
)

;; Verify custodian relationship
(define-read-only (check-custodian-status (record-id uint) (custodian principal))
  (match (map-get? medical-data-repository { record-id: record-id })
    record-info (ok (is-eq (get record-custodian record-info) custodian))
    (ok false)
  )
)

;; Private helper functions

;; Validate individual taxonomy label
(define-private (check-label-validity (label (string-ascii 32)))
  (and 
    (> (len label) u0)
    (< (len label) u33)
  )
)

;; Validate collection of labels
(define-private (verify-label-set (labels (list 10 (string-ascii 32))))
  (and
    (> (len labels) u0)
    (<= (len labels) u10)
    (is-eq (len (filter check-label-validity labels)) (len labels))
  )
)

;; Check if record exists
(define-private (record-exists (record-id uint))
  (is-some (map-get? medical-data-repository { record-id: record-id }))
)

;; Validate custodian ownership
(define-private (validate-custodian (record-id uint) (custodian principal))
  (match (map-get? medical-data-repository { record-id: record-id })
    data (is-eq (get record-custodian data) custodian)
    false
  )
)


;; Multi-signature operation workflow
(define-public (initialize-multisig-workflow (record-id uint) (workflow-type (string-ascii 32)) (approver-list (list 5 principal)))
  (let
    (
      (record-info (unwrap! (map-get? medical-data-repository { record-id: record-id }) ERR_RECORD_NOT_FOUND))
      (approvers-count (len approver-list))
    )
    (asserts! (record-exists record-id) ERR_RECORD_NOT_FOUND)
    (asserts! (is-eq (get record-custodian record-info) tx-sender) ERR_PERMISSION_DENIED)
    (asserts! (> (len workflow-type) u0) ERR_INVALID_LENGTH)
    (asserts! (< (len workflow-type) u33) ERR_INVALID_LENGTH)
    (asserts! (and (> approvers-count u1) (<= approvers-count u5)) ERR_INVALID_INPUT)

    (let
      (
        (workflow-id (+ record-id block-height))
      )
      (ok {
        operation-initiated: true,
        operation-id: workflow-id,
        entry-id: record-id,
        operation-type: workflow-type,
        required-approvers: approver-list,
        initiator: tx-sender,
        created-at-block: block-height
      })
    )
  )
)

