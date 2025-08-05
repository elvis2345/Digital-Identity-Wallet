;; ========================================
;; DIGITAL IDENTITY WALLET CONTRACT
;; ========================================
;; A self-sovereign identity system for storing verified credentials
;; and selectively sharing information with third parties

;; Contract constants
(define-constant CONTRACT_OWNER tx-sender)
(define-constant ERR_UNAUTHORIZED (err u100))
(define-constant ERR_NOT_FOUND (err u101))
(define-constant ERR_ALREADY_EXISTS (err u102))
(define-constant ERR_INVALID_CREDENTIAL (err u103))
(define-constant ERR_EXPIRED_CREDENTIAL (err u104))
(define-constant ERR_INVALID_ISSUER (err u105))
(define-constant ERR_INVALID_SIGNATURE (err u106))
(define-constant ERR_INVALID_SHARE_REQUEST (err u107))

;; Data structures
(define-map identity-wallets
  { owner: principal }
  {
    created-at: uint,
    updated-at: uint,
    is-active: bool,
    credential-count: uint
  }
)

(define-map credentials
  { owner: principal, credential-id: (string-ascii 64) }
  {
    issuer: principal,
    credential-type: (string-ascii 32),
    credential-hash: (buff 32),
    issued-at: uint,
    expires-at: uint,
    is-revoked: bool,
    metadata: (string-ascii 256)
  }
)

(define-map verified-issuers
  { issuer: principal }
  {
    name: (string-ascii 64),
    verification-level: uint,
    added-at: uint,
    is-active: bool
  }
)

(define-map sharing-permissions
  { owner: principal, requester: principal, credential-id: (string-ascii 64) }
  {
    granted-at: uint,
    expires-at: uint,
    permission-type: (string-ascii 16),
    is-active: bool
  }
)

(define-map share-requests
  { requester: principal, owner: principal, request-id: (string-ascii 64) }
  {
    credential-types: (list 5 (string-ascii 32)),
    purpose: (string-ascii 128),
    requested-at: uint,
    expires-at: uint,
    status: (string-ascii 16)
  }
)

;; Private functions
(define-private (is-valid-issuer (issuer principal))
  (match (map-get? verified-issuers { issuer: issuer })
    issuer-data (get is-active issuer-data)
    false
  )
)

(define-private (is-credential-expired (expires-at uint))
  (> stacks-block-height expires-at)
)

(define-private (generate-credential-hash (issuer principal) (owner principal) (credential-type (string-ascii 32)) (data (string-ascii 256)))
  (keccak256 (concat
    (concat
      (unwrap-panic (to-consensus-buff? issuer))
      (unwrap-panic (to-consensus-buff? owner))
    )
    (concat
      (unwrap-panic (to-consensus-buff? credential-type))
      (unwrap-panic (to-consensus-buff? data))
    )
  ))
)

;; Public functions

;; Initialize identity wallet
(define-public (create-identity-wallet)
  (let ((wallet-exists (is-some (map-get? identity-wallets { owner: tx-sender }))))
    (asserts! (not wallet-exists) ERR_ALREADY_EXISTS)
    (ok (map-set identity-wallets
      { owner: tx-sender }
      {
        created-at: stacks-block-height,
        updated-at: stacks-block-height,
        is-active: true,
        credential-count: u0
      }
    ))
  )
)

;; Add verified issuer (only contract owner)
(define-public (add-verified-issuer (issuer principal) (name (string-ascii 64)) (verification-level uint))
  (begin
    (asserts! (is-eq tx-sender CONTRACT_OWNER) ERR_UNAUTHORIZED)
    (asserts! (is-none (map-get? verified-issuers { issuer: issuer })) ERR_ALREADY_EXISTS)
    (ok (map-set verified-issuers
      { issuer: issuer }
      {
        name: name,
        verification-level: verification-level,
        added-at: stacks-block-height,
        is-active: true
      }
    ))
  )
)

;; Issue a credential (only verified issuers)
(define-public (issue-credential
  (owner principal)
  (credential-id (string-ascii 64))
  (credential-type (string-ascii 32))
  (data (string-ascii 256))
  (expires-at uint))
  (let (
    (wallet (unwrap! (map-get? identity-wallets { owner: owner }) ERR_NOT_FOUND))
    (credential-exists (is-some (map-get? credentials { owner: owner, credential-id: credential-id })))
  )
    (asserts! (is-valid-issuer tx-sender) ERR_INVALID_ISSUER)
    (asserts! (get is-active wallet) ERR_UNAUTHORIZED)
    (asserts! (not credential-exists) ERR_ALREADY_EXISTS)
    (asserts! (> expires-at stacks-block-height) ERR_INVALID_CREDENTIAL)

    (map-set credentials
      { owner: owner, credential-id: credential-id }
      {
        issuer: tx-sender,
        credential-type: credential-type,
        credential-hash: (generate-credential-hash tx-sender owner credential-type data),
        issued-at: stacks-block-height,
        expires-at: expires-at,
        is-revoked: false,
        metadata: data
      }
    )

    (map-set identity-wallets
      { owner: owner }
      (merge wallet {
        updated-at: stacks-block-height,
        credential-count: (+ (get credential-count wallet) u1)
      })
    )

    (ok credential-id)
  )
)

;; Revoke a credential (only issuer)
(define-public (revoke-credential (owner principal) (credential-id (string-ascii 64)))
  (let ((credential (unwrap! (map-get? credentials { owner: owner, credential-id: credential-id }) ERR_NOT_FOUND)))
    (asserts! (is-eq tx-sender (get issuer credential)) ERR_UNAUTHORIZED)
    (asserts! (not (get is-revoked credential)) ERR_INVALID_CREDENTIAL)

    (ok (map-set credentials
      { owner: owner, credential-id: credential-id }
      (merge credential { is-revoked: true })
    ))
  )
)

;; Request access to credentials
(define-public (request-credential-access
  (owner principal)
  (request-id (string-ascii 64))
  (credential-types (list 5 (string-ascii 32)))
  (purpose (string-ascii 128))
  (expires-at uint))
  (begin
    (asserts! (is-some (map-get? identity-wallets { owner: owner })) ERR_NOT_FOUND)
    (asserts! (> expires-at stacks-block-height) ERR_INVALID_SHARE_REQUEST)
    (asserts! (is-none (map-get? share-requests { requester: tx-sender, owner: owner, request-id: request-id })) ERR_ALREADY_EXISTS)

    (ok (map-set share-requests
      { requester: tx-sender, owner: owner, request-id: request-id }
      {
        credential-types: credential-types,
        purpose: purpose,
        requested-at: stacks-block-height,
        expires-at: expires-at,
        status: "pending"
      }
    ))
  )
)

;; Grant sharing permission (only credential owner)
(define-public (grant-sharing-permission
  (requester principal)
  (request-id (string-ascii 64))
  (credential-id (string-ascii 64))
  (permission-expires-at uint))
  (let (
    (request (unwrap! (map-get? share-requests { requester: requester, owner: tx-sender, request-id: request-id }) ERR_NOT_FOUND))
    (credential (unwrap! (map-get? credentials { owner: tx-sender, credential-id: credential-id }) ERR_NOT_FOUND))
  )
    (asserts! (is-eq (get status request) "pending") ERR_INVALID_SHARE_REQUEST)
    (asserts! (not (is-credential-expired (get expires-at request))) ERR_INVALID_SHARE_REQUEST)
    (asserts! (not (get is-revoked credential)) ERR_INVALID_CREDENTIAL)
    (asserts! (not (is-credential-expired (get expires-at credential))) ERR_EXPIRED_CREDENTIAL)
    (asserts! (> permission-expires-at stacks-block-height) ERR_INVALID_SHARE_REQUEST)

    ;; Update request status
    (map-set share-requests
      { requester: requester, owner: tx-sender, request-id: request-id }
      (merge request { status: "approved" })
    )

    ;; Grant permission
    (ok (map-set sharing-permissions
      { owner: tx-sender, requester: requester, credential-id: credential-id }
      {
        granted-at: stacks-block-height,
        expires-at: permission-expires-at,
        permission-type: "read",
        is-active: true
      }
    ))
  )
)

;; Revoke sharing permission (only credential owner)
(define-public (revoke-sharing-permission (requester principal) (credential-id (string-ascii 64)))
  (let ((permission (unwrap! (map-get? sharing-permissions { owner: tx-sender, requester: requester, credential-id: credential-id }) ERR_NOT_FOUND)))
    (asserts! (get is-active permission) ERR_NOT_FOUND)

    (ok (map-set sharing-permissions
      { owner: tx-sender, requester: requester, credential-id: credential-id }
      (merge permission { is-active: false })
    ))
  )
)

;; Read-only functions

;; Get identity wallet info
(define-read-only (get-identity-wallet (owner principal))
  (map-get? identity-wallets { owner: owner })
)

;; Get credential details (with permission check)
(define-read-only (get-credential (owner principal) (credential-id (string-ascii 64)))
  (let ((credential (map-get? credentials { owner: owner, credential-id: credential-id })))
    (if (is-eq tx-sender owner)
      credential
      (let ((permission (map-get? sharing-permissions { owner: owner, requester: tx-sender, credential-id: credential-id })))
        (if (and
          (is-some permission)
          (get is-active (unwrap-panic permission))
          (not (is-credential-expired (get expires-at (unwrap-panic permission))))
        )
          credential
          none
        )
      )
    )
  )
)

;; Verify credential authenticity
(define-read-only (verify-credential
  (owner principal)
  (credential-id (string-ascii 64))
  (expected-hash (buff 32)))
  (match (map-get? credentials { owner: owner, credential-id: credential-id })
    credential
      (and
        (not (get is-revoked credential))
        (not (is-credential-expired (get expires-at credential)))
        (is-eq (get credential-hash credential) expected-hash)
        (is-valid-issuer (get issuer credential))
      )
    false
  )
)

;; Get verified issuer info
(define-read-only (get-verified-issuer (issuer principal))
  (map-get? verified-issuers { issuer: issuer })
)

;; Check if user has permission to access credential
(define-read-only (has-credential-access (owner principal) (credential-id (string-ascii 64)))
  (or
    (is-eq tx-sender owner)
    (match (map-get? sharing-permissions { owner: owner, requester: tx-sender, credential-id: credential-id })
      permission
        (and
          (get is-active permission)
          (not (is-credential-expired (get expires-at permission)))
        )
      false
    )
  )
)

;; Get share request status
(define-read-only (get-share-request (requester principal) (owner principal) (request-id (string-ascii 64)))
  (map-get? share-requests { requester: requester, owner: owner, request-id: request-id })
)
