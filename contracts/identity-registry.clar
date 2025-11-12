;; contracts/identity-registry.clar
(define-constant ERR-NOT-AUTHORIZED u100)
(define-constant ERR-ALREADY-REGISTERED u101)
(define-constant ERR-INVALID-HASH-LENGTH u102)
(define-constant ERR-INVALID-SALT u103)
(define-constant ERR-IDENTITY-NOT-FOUND u104)
(define-constant ERR-HASH-EXISTS u105)
(define-constant ERR-INVALID-METADATA u106)
(define-constant ERR-REVOKED u107)
(define-constant ERR-UPGRADE-NOT-ALLOWED u108)
(define-constant ERR-MAX-IDENTITIES u109)
(define-constant ERR-INVALID-TIMESTAMP u110)

(define-constant CONTRACT-OWNER tx-sender)
(define-constant HASH-LENGTH u64)
(define-constant MAX-IDENTITIES u1000000)
(define-constant METADATA-LENGTH u256)

(define-data-var next-identity-id uint u0)
(define-data-var registry-paused bool false)
(define-data-var upgrade-authority (optional principal) none)
(define-data-var total-registered uint u0)

(define-map identities
  { id: uint }
  {
    owner: principal,
    biometric-hash: (string-ascii 64),
    salt: uint,
    registered-at: uint,
    last-updated: uint,
    revoked: bool,
    metadata: (optional (string-utf8 256))
  }
)

(define-map user-identities
  { owner: principal }
  { identity-id: uint, active: bool }
)

(define-map hash-index
  { biometric-hash: (string-ascii 64) }
  { identity-id: uint, owner: principal }
)

(define-read-only (get-identity-by-id (id uint))
  (map-get? identities { id: id })
)

(define-read-only (get-user-identity (user principal))
  (map-get? user-identities { owner: user })
)

(define-read-only (get-identity-by-hash (biometric-hash (string-ascii 64)))
  (map-get? hash-index { biometric-hash: biometric-hash })
)

(define-read-only (is-paused)
  (var-get registry-paused)
)

(define-read-only (get-total-registered)
  (ok (var-get total-registered))
)

(define-read-only (get-next-id)
  (ok (var-get next-identity-id))
)

(define-private (validate-hash (biometric-hash (string-ascii 64)))
  (if (is-eq (len biometric-hash) HASH-LENGTH)
      (ok true)
      (err ERR-INVALID-HASH-LENGTH))
)

(define-private (validate-salt (salt uint))
  (if (> salt u0)
      (ok true)
      (err ERR-INVALID-SALT))
)

(define-private (validate-metadata (metadata (optional (string-utf8 256))))
  (match metadata
    data (if (<= (len data) METADATA-LENGTH)
             (ok true)
             (err ERR-INVALID-METADATA))
    (ok true))
)

(define-private (is-owner-or-admin (caller principal) (owner principal))
  (or (is-eq caller owner) (is-eq caller CONTRACT-OWNER))
)

(define-public (register-identity
  (biometric-hash (string-ascii 64))
  (salt uint)
  (metadata (optional (string-utf8 256)))
)
  (let (
    (caller tx-sender)
    (existing-user (map-get? user-identities { owner: caller }))
    (existing-hash (map-get? hash-index { biometric-hash: biometric-hash }))
    (current-id (var-get next-identity-id))
    (total (var-get total-registered))
  )
    (asserts! (not (var-get registry-paused)) (err ERR-NOT-AUTHORIZED))
    (asserts! (< total MAX-IDENTITIES) (err ERR-MAX-IDENTITIES))
    (try! (validate-hash biometric-hash))
    (try! (validate-salt salt))
    (try! (validate-metadata metadata))
    (asserts! (is-none existing-user) (err ERR-ALREADY-REGISTERED))
    (asserts! (is-none existing-hash) (err ERR-HASH-EXISTS))
    (map-set identities
      { id: current-id }
      {
        owner: caller,
        biometric-hash: biometric-hash,
        salt: salt,
        registered-at: block-height,
        last-updated: block-height,
        revoked: false,
        metadata: metadata
      }
    )
    (map-set user-identities
      { owner: caller }
      { identity-id: current-id, active: true }
    )
    (map-set hash-index
      { biometric-hash: biometric-hash }
      { identity-id: current-id, owner: caller }
    )
    (var-set next-identity-id (+ current-id u1))
    (var-set total-registered (+ total u1))
    (print { event: "identity-registered", id: current-id, owner: caller })
    (ok current-id)
  )
)

(define-public (update-identity
  (new-biometric-hash (string-ascii 64))
  (new-salt uint)
  (new-metadata (optional (string-utf8 256)))
)
  (let (
    (caller tx-sender)
    (user-entry (unwrap! (map-get? user-identities { owner: caller }) (err ERR-IDENTITY-NOT-FOUND)))
    (identity-id (get identity-id user-entry))
    (identity (unwrap! (map-get? identities { id: identity-id }) (err ERR-IDENTITY-NOT-FOUND)))
    (old-hash (get biometric-hash identity))
    (existing-new-hash (map-get? hash-index { biometric-hash: new-biometric-hash }))
  )
    (asserts! (get active user-entry) (err ERR-REVOKED))
    (asserts! (is-owner-or-admin caller (get owner identity)) (err ERR-NOT-AUTHORIZED))
    (try! (validate-hash new-biometric-hash))
    (try! (validate-salt new-salt))
    (try! (validate-metadata new-metadata))
    (asserts! (or (is-eq old-hash new-biometric-hash)
                  (is-none existing-new-hash))
              (err ERR-HASH-EXISTS))
    (map-set identities
      { id: identity-id }
      (merge identity
        {
          biometric-hash: new-biometric-hash,
          salt: new-salt,
          last-updated: block-height,
          metadata: new-metadata
        }
      )
    )
    (if (not (is-eq old-hash new-biometric-hash))
        (begin
          (map-delete hash-index { biometric-hash: old-hash })
          (map-set hash-index
            { biometric-hash: new-biometric-hash }
            { identity-id: identity-id, owner: caller }
          )
        )
        (ok true)
    )
    (print { event: "identity-updated", id: identity-id, owner: caller })
    (ok identity-id)
  )
)

(define-public (revoke-identity)
  (let (
    (caller tx-sender)
    (user-entry (unwrap! (map-get? user-identities { owner: caller }) (err ERR-IDENTITY-NOT-FOUND)))
    (identity-id (get identity-id user-entry))
    (identity (unwrap! (map-get? identities { id: identity-id }) (err ERR-IDENTITY-NOT-FOUND)))
  )
    (asserts! (is-owner-or-admin caller (get owner identity)) (err ERR-NOT-AUTHORIZED))
    (asserts! (not (get revoked identity)) (err ERR-REVOKED))
    (map-set identities
      { id: identity-id }
      (merge identity { revoked: true, last-updated: block-height })
    )
    (map-set user-identities
      { owner: caller }
      (merge user-entry { active: false })
    )
    (print { event: "identity-revoked", id: identity-id, owner: caller })
    (ok true)
  )
)

(define-public (pause-registry)
  (begin
    (asserts! (is-eq tx-sender CONTRACT-OWNER) (err ERR-NOT-AUTHORIZED))
    (var-set registry-paused true)
    (ok true)
  )
)

(define-public (unpause-registry)
  (begin
    (asserts! (is-eq tx-sender CONTRACT-OWNER) (err ERR-NOT-AUTHORIZED))
    (var-set registry-paused false)
    (ok true)
  )
)

(define-public (transfer-ownership (new-owner principal))
  (begin
    (asserts! (is-eq tx-sender CONTRACT-OWNER) (err ERR-NOT-AUTHORIZED))
    (var-set upgrade-authority (some new-owner))
    (ok true)
  )
)

(define-public (accept-ownership)
  (let ((new-owner tx-sender)
        (pending (var-get upgrade-authority)))
    (asserts! (is-some pending) (err ERR-UPGRADE-NOT-ALLOWED))
    (asserts! (is-eq (unwrap! pending (err ERR-UPGRADE-NOT-ALLOWED)) new-owner) (err ERR-UPGRADE-NOT-ALLOWED))
    (var-set upgrade-authority none)
    (ok true)
  )
)