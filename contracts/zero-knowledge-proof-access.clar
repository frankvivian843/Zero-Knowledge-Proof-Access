(define-constant contract-owner tx-sender)
(define-constant err-owner-only (err u100))
(define-constant err-invalid-proof (err u101))
(define-constant err-access-denied (err u102))
(define-constant err-already-registered (err u103))
(define-constant err-not-registered (err u104))
(define-constant err-invalid-challenge (err u105))
(define-constant err-proof-expired (err u106))
(define-constant err-invalid-commitment (err u107))
(define-constant err-insufficient-reputation (err u108))
(define-constant err-reputation-penalty (err u109))
(define-constant err-access-too-early (err u110))
(define-constant err-access-too-late (err u111))
(define-constant err-invalid-time-window (err u112))
(define-constant err-delegation-not-found (err u113))
(define-constant err-delegation-expired (err u114))
(define-constant err-invalid-delegation (err u115))
(define-constant err-delegation-limit-reached (err u116))
(define-constant err-no-session (err u117))
(define-constant err-invalid-session (err u118))
(define-constant err-invalid-duration (err u119))
(define-constant err-voucher-not-found (err u120))
(define-constant err-voucher-expired (err u121))
(define-constant err-voucher-inactive (err u122))
(define-constant err-invalid-voucher (err u123))

(define-data-var proof-validity-duration uint u1440)
(define-data-var challenge-difficulty uint u1000000)
(define-data-var total-registered-users uint u0)
(define-data-var total-access-attempts uint u0)
(define-data-var total-successful-accesses uint u0)
(define-data-var reputation-decay-rate uint u5)
(define-data-var reputation-bonus-threshold uint u100)
(define-data-var max-delegations-per-user uint u5)
(define-data-var next-delegation-id uint u1)

(define-map user-commitments
  { user: principal }
  {
    commitment-hash: (buff 32),
    registered-at: uint,
    access-level: uint,
    total-accesses: uint,
    last-access: uint
  }
)

(define-map access-proofs
  { proof-id: uint }
  {
    user: principal,
    proof-hash: (buff 32),
    challenge: uint,
    response: uint,
    created-at: uint,
    is-verified: bool,
    access-granted: bool
  }
)

(define-map resource-access
  { resource-id: uint }
  {
    name: (string-ascii 64),
    required-level: uint,
    total-accesses: uint,
    is-active: bool,
    created-by: principal
  }
)

(define-map user-sessions
  { user: principal }
  {
    session-id: uint,
    proof-id: uint,
    expires-at: uint,
    is-active: bool
  }
)

(define-map user-reputation
  { user: principal }
  {
    reputation-score: uint,
    successful-proofs: uint,
    failed-proofs: uint,
    last-activity: uint,
    consecutive-successes: uint,
    reputation-level: uint
  }
)

(define-map time-locked-resources
  { resource-id: uint }
  {
    unlock-height: uint,
    lock-duration: uint,
    access-window-start: uint,
    access-window-end: uint,
    is-recurring: bool,
    recurrence-interval: uint
  }
)

(define-map access-delegations
  { delegation-id: uint }
  {
    delegator: principal,
    delegate: principal,
    resource-id: uint,
    created-at: uint,
    expires-at: uint,
    is-active: bool,
    uses-remaining: uint
  }
)

(define-map user-delegation-count
  { user: principal }
  { active-delegations: uint }
)

(define-map access-vouchers
  { voucher: (buff 32) }
  {
    resource-id: uint,
    expires-at: uint,
    is-active: bool,
    uses-remaining: uint,
    issued-by: principal
  }
)

(define-data-var next-proof-id uint u1)
(define-data-var next-resource-id uint u1)
(define-data-var next-session-id uint u1)

(define-read-only (get-user-commitment (user principal))
  (map-get? user-commitments { user: user })
)

(define-read-only (get-proof-details (proof-id uint))
  (map-get? access-proofs { proof-id: proof-id })
)

(define-read-only (get-resource-info (resource-id uint))
  (map-get? resource-access { resource-id: resource-id })
)

(define-read-only (get-user-session (user principal))
  (map-get? user-sessions { user: user })
)

(define-read-only (get-user-reputation (user principal))
  (map-get? user-reputation { user: user })
)

(define-read-only (get-time-lock-info (resource-id uint))
  (map-get? time-locked-resources { resource-id: resource-id })
)

(define-read-only (get-delegation (delegation-id uint))
  (map-get? access-delegations { delegation-id: delegation-id })
)

(define-read-only (get-user-delegation-count (user principal))
  (default-to { active-delegations: u0 }
    (map-get? user-delegation-count { user: user })
  )
)

(define-read-only (get-voucher (voucher (buff 32)))
  (map-get? access-vouchers { voucher: voucher })
)

(define-read-only (get-contract-stats)
  {
    total-users: (var-get total-registered-users),
    total-attempts: (var-get total-access-attempts),
    total-successful: (var-get total-successful-accesses),
    proof-validity: (var-get proof-validity-duration),
    challenge-difficulty: (var-get challenge-difficulty)
  }
)

(define-read-only (is-user-registered (user principal))
  (is-some (map-get? user-commitments { user: user }))
)

(define-read-only (is-session-valid (user principal))
  (match (map-get? user-sessions { user: user })
    session (and 
      (get is-active session)
      (> (get expires-at session) stacks-block-height)
    )
    false
  )
)

(define-public (issue-voucher (voucher (buff 32)) (resource-id uint) (expires-in uint) (max-uses uint))
  (let (
    (resource-data (unwrap! (get-resource-info resource-id) err-not-registered))
    (existing (map-get? access-vouchers { voucher: voucher }))
    (expiry (+ stacks-block-height expires-in))
  )
    (asserts! (is-eq tx-sender contract-owner) err-owner-only)
    (asserts! (is-none existing) err-invalid-voucher)
    (asserts! (get is-active resource-data) err-access-denied)
    (asserts! (> expires-in u0) err-invalid-time-window)
    (asserts! (> max-uses u0) err-invalid-voucher)
    (map-set access-vouchers
      { voucher: voucher }
      {
        resource-id: resource-id,
        expires-at: expiry,
        is-active: true,
        uses-remaining: max-uses,
        issued-by: tx-sender
      }
    )
    (ok true)
  )
)

(define-public (redeem-voucher (voucher (buff 32)))
  (let (
    (voucher-data (unwrap! (get-voucher voucher) err-voucher-not-found))
    (resource-id (get resource-id voucher-data))
    (resource-data (unwrap! (get-resource-info resource-id) err-not-registered))
    (current-uses (get uses-remaining voucher-data))
    (new-uses (if (> current-uses u0) (- current-uses u1) u0))
    (new-active (if (> new-uses u0) true false))
  )
    (asserts! (get is-active voucher-data) err-voucher-inactive)
    (asserts! (> (get expires-at voucher-data) stacks-block-height) err-voucher-expired)
    (asserts! (get is-active resource-data) err-access-denied)
    (asserts! (is-resource-accessible resource-id) err-access-too-early)
    (map-set access-vouchers
      { voucher: voucher }
      (merge voucher-data {
        uses-remaining: new-uses,
        is-active: new-active
      })
    )
    (map-set resource-access
      { resource-id: resource-id }
      (merge resource-data {
        total-accesses: (+ (get total-accesses resource-data) u1)
      })
    )
    (ok resource-id)
  )
)

(define-read-only (is-delegation-valid (delegation-id uint))
  (match (map-get? access-delegations { delegation-id: delegation-id })
    delegation (and
      (get is-active delegation)
      (> (get expires-at delegation) stacks-block-height)
      (> (get uses-remaining delegation) u0)
    )
    false
  )
)

(define-read-only (has-delegated-access (delegate principal) (resource-id uint))
  (let (
    (delegation-count (get active-delegations (get-user-delegation-count delegate)))
  )
    (> delegation-count u0)
  )
)

(define-read-only (generate-challenge (seed uint))
  (+ (var-get challenge-difficulty) 
     (mod (+ seed stacks-block-height (stx-get-balance tx-sender)) u999999))
)

(define-read-only (calculate-reputation-score (user principal))
  (match (map-get? user-reputation { user: user })
    reputation 
    (let (
      (base-score (get reputation-score reputation))
      (decay-blocks (- stacks-block-height (get last-activity reputation)))
      (decay-amount (* decay-blocks (var-get reputation-decay-rate)))
    )
      (if (> decay-amount base-score)
        u0
        (- base-score decay-amount)
      )
    )
    u0
  )
)

(define-read-only (get-reputation-level (user principal))
  (let (
    (score (calculate-reputation-score user))
  )
    (if (>= score u1000) u5
    (if (>= score u500) u4
    (if (>= score u200) u3
    (if (>= score u50) u2
    (if (>= score u10) u1
    u0)))))
  )
)

(define-read-only (is-resource-accessible (resource-id uint))
  (match (map-get? time-locked-resources { resource-id: resource-id })
    time-lock
    (let (
      (current-height stacks-block-height)
      (unlock-height (get unlock-height time-lock))
      (window-start (get access-window-start time-lock))
      (window-end (get access-window-end time-lock))
    )
      (if (get is-recurring time-lock)
        (let (
          (interval (get recurrence-interval time-lock))
          (cycles-passed (/ (- current-height unlock-height) interval))
          (cycle-position (mod (- current-height unlock-height) interval))
          (window-size (- window-end window-start))
        )
          (and 
            (>= current-height unlock-height)
            (<= cycle-position window-size)
          )
        )
        (and 
          (>= current-height window-start)
          (<= current-height window-end)
        )
      )
    )
    true
  )
)

(define-private (hash-secret (secret uint) (nonce uint))
  (keccak256 (concat 
    (unwrap-panic (to-consensus-buff? secret))
    (unwrap-panic (to-consensus-buff? nonce))
  ))
)

(define-private (verify-commitment (secret uint) (nonce uint) (commitment (buff 32)))
  (is-eq commitment (hash-secret secret nonce))
)

(define-private (calculate-proof-response (secret uint) (challenge uint))
  (+ secret challenge)
)

(define-private (verify-proof-response (response uint) (challenge uint) (commitment (buff 32)))
  (let (
    (derived-secret (- response challenge))
    (test-commitment (hash-secret derived-secret u0))
  )
    (is-eq commitment test-commitment)
  )
)

(define-private (update-user-reputation (user principal) (is-success bool))
  (let (
    (current-reputation (default-to 
      {
        reputation-score: u10,
        successful-proofs: u0,
        failed-proofs: u0,
        last-activity: stacks-block-height,
        consecutive-successes: u0,
        reputation-level: u1
      }
      (map-get? user-reputation { user: user })
    ))
  )
    (if is-success
      (let (
        (new-consecutive (+ (get consecutive-successes current-reputation) u1))
        (bonus-points (if (>= new-consecutive (var-get reputation-bonus-threshold)) u50 u10))
        (new-score (+ (get reputation-score current-reputation) bonus-points))
      )
        (map-set user-reputation
          { user: user }
          (merge current-reputation {
            reputation-score: new-score,
            successful-proofs: (+ (get successful-proofs current-reputation) u1),
            last-activity: stacks-block-height,
            consecutive-successes: new-consecutive,
            reputation-level: (get-reputation-level user)
          })
        )
      )
      (let (
        (penalty-points (if (> u20 (get reputation-score current-reputation)) 
                          (get reputation-score current-reputation) 
                          u20))
        (new-score (- (get reputation-score current-reputation) penalty-points))
      )
        (map-set user-reputation
          { user: user }
          (merge current-reputation {
            reputation-score: new-score,
            failed-proofs: (+ (get failed-proofs current-reputation) u1),
            last-activity: stacks-block-height,
            consecutive-successes: u0,
            reputation-level: (get-reputation-level user)
          })
        )
      )
    )
  )
)

(define-public (register-user (commitment-hash (buff 32)) (access-level uint))
  (let (
    (user tx-sender)
  )
    (asserts! (not (is-user-registered user)) err-already-registered)
    (asserts! (<= access-level u10) err-invalid-commitment)
    
    (map-set user-commitments
      { user: user }
      {
        commitment-hash: commitment-hash,
        registered-at: stacks-block-height,
        access-level: access-level,
        total-accesses: u0,
        last-access: u0
      }
    )
    
    (var-set total-registered-users (+ (var-get total-registered-users) u1))
    (update-user-reputation user true)
    (ok true)
  )
)

(define-public (create-resource (name (string-ascii 64)) (required-level uint))
  (let (
    (resource-id (var-get next-resource-id))
  )
    (asserts! (is-eq tx-sender contract-owner) err-owner-only)
    (asserts! (<= required-level u10) err-invalid-commitment)
    
    (map-set resource-access
      { resource-id: resource-id }
      {
        name: name,
        required-level: required-level,
        total-accesses: u0,
        is-active: true,
        created-by: tx-sender
      }
    )
    
    (var-set next-resource-id (+ resource-id u1))
    (ok resource-id)
  )
)

(define-public (submit-proof (secret uint) (challenge uint))
  (let (
    (user tx-sender)
    (proof-id (var-get next-proof-id))
    (response (calculate-proof-response secret challenge))
    (user-data (unwrap! (get-user-commitment user) err-not-registered))
    (commitment (get commitment-hash user-data))
  )
    (asserts! (is-user-registered user) err-not-registered)
    (asserts! (>= challenge (var-get challenge-difficulty)) err-invalid-challenge)
    
    (let (
      (is-valid (verify-proof-response response challenge commitment))
    )
      (map-set access-proofs
        { proof-id: proof-id }
        {
          user: user,
          proof-hash: (keccak256 (concat 
            (unwrap-panic (to-consensus-buff? secret))
            (unwrap-panic (to-consensus-buff? challenge))
          )),
          challenge: challenge,
          response: response,
          created-at: stacks-block-height,
          is-verified: is-valid,
          access-granted: is-valid
        }
      )
      
      (var-set next-proof-id (+ proof-id u1))
      (var-set total-access-attempts (+ (var-get total-access-attempts) u1))
      
      (if is-valid
        (begin
          (var-set total-successful-accesses (+ (var-get total-successful-accesses) u1))
          (update-user-reputation user true)
          (ok proof-id)
        )
        (begin
          (update-user-reputation user false)
          err-invalid-proof
        )
      )
    )
  )
)

(define-public (request-access (resource-id uint) (proof-id uint))
  (let (
    (user tx-sender)
    (proof-data (unwrap! (get-proof-details proof-id) err-invalid-proof))
    (resource-data (unwrap! (get-resource-info resource-id) err-not-registered))
    (user-data (unwrap! (get-user-commitment user) err-not-registered))
    (session-id (var-get next-session-id))
  )
    (asserts! (is-eq (get user proof-data) user) err-access-denied)
    (asserts! (get is-verified proof-data) err-invalid-proof)
    (asserts! (get access-granted proof-data) err-access-denied)
    (asserts! (get is-active resource-data) err-access-denied)
    (asserts! (>= stacks-block-height (+ (get created-at proof-data) (var-get proof-validity-duration))) err-proof-expired)
    (asserts! (>= (get access-level user-data) (get required-level resource-data)) err-access-denied)
    (asserts! (>= (get-reputation-level user) (get required-level resource-data)) err-insufficient-reputation)
    (asserts! (is-resource-accessible resource-id) err-access-too-early)
    
    (map-set user-sessions
      { user: user }
      {
        session-id: session-id,
        proof-id: proof-id,
        expires-at: (+ stacks-block-height u144),
        is-active: true
      }
    )
    
    (map-set user-commitments
      { user: user }
      (merge user-data {
        total-accesses: (+ (get total-accesses user-data) u1),
        last-access: stacks-block-height
      })
    )
    
    (map-set resource-access
      { resource-id: resource-id }
      (merge resource-data {
        total-accesses: (+ (get total-accesses resource-data) u1)
      })
    )
    
    (var-set next-session-id (+ session-id u1))
    (ok session-id)
  )
)

(define-public (revoke-access (user principal))
  (begin
    (asserts! (is-eq tx-sender contract-owner) err-owner-only)
    (asserts! (is-user-registered user) err-not-registered)
    
    (match (map-get? user-sessions { user: user })
      session (map-set user-sessions
        { user: user }
        (merge session { is-active: false })
      )
      true
    )
    
    (ok true)
  )
)

(define-public (deactivate-resource (resource-id uint))
  (let (
    (resource-data (unwrap! (get-resource-info resource-id) err-not-registered))
  )
    (asserts! (is-eq tx-sender contract-owner) err-owner-only)
    
    (map-set resource-access
      { resource-id: resource-id }
      (merge resource-data { is-active: false })
    )
    
    (ok true)
  )
)

(define-public (update-proof-validity (new-duration uint))
  (begin
    (asserts! (is-eq tx-sender contract-owner) err-owner-only)
    (asserts! (and (>= new-duration u1) (<= new-duration u10080)) err-invalid-proof)
    
    (var-set proof-validity-duration new-duration)
    (ok true)
  )
)

(define-public (update-challenge-difficulty (new-difficulty uint))
  (begin
    (asserts! (is-eq tx-sender contract-owner) err-owner-only)
    (asserts! (>= new-difficulty u100000) err-invalid-challenge)
    
    (var-set challenge-difficulty new-difficulty)
    (ok true)
  )
)

(define-public (create-reputation-resource (name (string-ascii 64)) (required-reputation-level uint))
  (let (
    (resource-id (var-get next-resource-id))
  )
    (asserts! (is-eq tx-sender contract-owner) err-owner-only)
    (asserts! (<= required-reputation-level u5) err-invalid-commitment)
    
    (map-set resource-access
      { resource-id: resource-id }
      {
        name: name,
        required-level: required-reputation-level,
        total-accesses: u0,
        is-active: true,
        created-by: tx-sender
      }
    )
    
    (var-set next-resource-id (+ resource-id u1))
    (ok resource-id)
  )
)

(define-public (boost-reputation (target-user principal))
  (let (
    (current-reputation (unwrap! (get-user-reputation target-user) err-not-registered))
    (bonus-amount u25)
    (new-score (+ (get reputation-score current-reputation) bonus-amount))
  )
    (asserts! (is-eq tx-sender contract-owner) err-owner-only)
    
    (map-set user-reputation
      { user: target-user }
      (merge current-reputation {
        reputation-score: new-score,
        last-activity: stacks-block-height,
        reputation-level: (get-reputation-level target-user)
      })
    )
    
    (ok new-score)
  )
)

(define-public (penalize-reputation (target-user principal))
  (let (
    (current-reputation (unwrap! (get-user-reputation target-user) err-not-registered))
    (penalty-amount u50)
    (new-score (if (> penalty-amount (get reputation-score current-reputation))
                  u0
                  (- (get reputation-score current-reputation) penalty-amount)))
  )
    (asserts! (is-eq tx-sender contract-owner) err-owner-only)
    
    (map-set user-reputation
      { user: target-user }
      (merge current-reputation {
        reputation-score: new-score,
        last-activity: stacks-block-height,
        consecutive-successes: u0,
        reputation-level: (get-reputation-level target-user)
      })
    )
    
    (ok new-score)
  )
)

(define-public (create-time-locked-resource 
  (name (string-ascii 64)) 
  (required-level uint)
  (unlock-height uint)
  (access-window-start uint) 
  (access-window-end uint)
  (is-recurring bool)
  (recurrence-interval uint))
  (let (
    (resource-id (var-get next-resource-id))
  )
    (asserts! (is-eq tx-sender contract-owner) err-owner-only)
    (asserts! (<= required-level u10) err-invalid-commitment)
    (asserts! (> unlock-height stacks-block-height) err-invalid-time-window)
    (asserts! (>= access-window-end access-window-start) err-invalid-time-window)
    (asserts! (>= access-window-start unlock-height) err-invalid-time-window)
    
    (map-set resource-access
      { resource-id: resource-id }
      {
        name: name,
        required-level: required-level,
        total-accesses: u0,
        is-active: true,
        created-by: tx-sender
      }
    )
    
    (map-set time-locked-resources
      { resource-id: resource-id }
      {
        unlock-height: unlock-height,
        lock-duration: (- access-window-end access-window-start),
        access-window-start: access-window-start,
        access-window-end: access-window-end,
        is-recurring: is-recurring,
        recurrence-interval: recurrence-interval
      }
    )
    
    (var-set next-resource-id (+ resource-id u1))
    (ok resource-id)
  )
)

(define-public (create-scheduled-resource 
  (name (string-ascii 64))
  (required-level uint)
  (start-height uint)
  (duration uint))
  (let (
    (resource-id (var-get next-resource-id))
    (end-height (+ start-height duration))
  )
    (asserts! (is-eq tx-sender contract-owner) err-owner-only)
    (asserts! (<= required-level u10) err-invalid-commitment)
    (asserts! (> start-height stacks-block-height) err-invalid-time-window)
    (asserts! (> duration u0) err-invalid-time-window)
    
    (map-set resource-access
      { resource-id: resource-id }
      {
        name: name,
        required-level: required-level,
        total-accesses: u0,
        is-active: true,
        created-by: tx-sender
      }
    )
    
    (map-set time-locked-resources
      { resource-id: resource-id }
      {
        unlock-height: start-height,
        lock-duration: duration,
        access-window-start: start-height,
        access-window-end: end-height,
        is-recurring: false,
        recurrence-interval: u0
      }
    )
    
    (var-set next-resource-id (+ resource-id u1))
    (ok resource-id)
  )
)

(define-public (create-recurring-resource
  (name (string-ascii 64))
  (required-level uint)
  (first-unlock uint)
  (window-duration uint)
  (interval uint))
  (let (
    (resource-id (var-get next-resource-id))
  )
    (asserts! (is-eq tx-sender contract-owner) err-owner-only)
    (asserts! (<= required-level u10) err-invalid-commitment)
    (asserts! (> first-unlock stacks-block-height) err-invalid-time-window)
    (asserts! (> window-duration u0) err-invalid-time-window)
    (asserts! (> interval window-duration) err-invalid-time-window)
    
    (map-set resource-access
      { resource-id: resource-id }
      {
        name: name,
        required-level: required-level,
        total-accesses: u0,
        is-active: true,
        created-by: tx-sender
      }
    )
    
    (map-set time-locked-resources
      { resource-id: resource-id }
      {
        unlock-height: first-unlock,
        lock-duration: window-duration,
        access-window-start: first-unlock,
        access-window-end: (+ first-unlock window-duration),
        is-recurring: true,
        recurrence-interval: interval
      }
    )
    
    (var-set next-resource-id (+ resource-id u1))
    (ok resource-id)
  )
)

(define-public (update-time-lock 
  (resource-id uint)
  (new-unlock-height uint)
  (new-window-start uint)
  (new-window-end uint))
  (let (
    (time-lock-data (unwrap! (get-time-lock-info resource-id) err-not-registered))
  )
    (asserts! (is-eq tx-sender contract-owner) err-owner-only)
    (asserts! (> new-unlock-height stacks-block-height) err-invalid-time-window)
    (asserts! (>= new-window-end new-window-start) err-invalid-time-window)
    (asserts! (>= new-window-start new-unlock-height) err-invalid-time-window)
    
    (map-set time-locked-resources
      { resource-id: resource-id }
      (merge time-lock-data {
        unlock-height: new-unlock-height,
        access-window-start: new-window-start,
        access-window-end: new-window-end,
        lock-duration: (- new-window-end new-window-start)
      })
    )
    
    (ok true)
  )
)

(define-public (extend-access-window (resource-id uint) (additional-blocks uint))
  (let (
    (time-lock-data (unwrap! (get-time-lock-info resource-id) err-not-registered))
    (new-end (+ (get access-window-end time-lock-data) additional-blocks))
  )
    (asserts! (is-eq tx-sender contract-owner) err-owner-only)
    (asserts! (> additional-blocks u0) err-invalid-time-window)
    
    (map-set time-locked-resources
      { resource-id: resource-id }
      (merge time-lock-data {
        access-window-end: new-end,
        lock-duration: (- new-end (get access-window-start time-lock-data))
      })
    )
    
    (ok new-end)
  )
)

(define-public (delegate-access 
  (delegate principal)
  (resource-id uint)
  (duration uint)
  (max-uses uint))
  (let (
    (delegator tx-sender)
    (delegation-id (var-get next-delegation-id))
    (delegator-data (unwrap! (get-user-commitment delegator) err-not-registered))
    (resource-data (unwrap! (get-resource-info resource-id) err-not-registered))
    (current-count (get active-delegations (get-user-delegation-count delegator)))
  )
    (asserts! (is-user-registered delegator) err-not-registered)
    (asserts! (not (is-eq delegator delegate)) err-invalid-delegation)
    (asserts! (< current-count (var-get max-delegations-per-user)) err-delegation-limit-reached)
    (asserts! (> duration u0) err-invalid-delegation)
    (asserts! (> max-uses u0) err-invalid-delegation)
    (asserts! (get is-active resource-data) err-access-denied)
    
    (map-set access-delegations
      { delegation-id: delegation-id }
      {
        delegator: delegator,
        delegate: delegate,
        resource-id: resource-id,
        created-at: stacks-block-height,
        expires-at: (+ stacks-block-height duration),
        is-active: true,
        uses-remaining: max-uses
      }
    )
    
    (map-set user-delegation-count
      { user: delegator }
      { active-delegations: (+ current-count u1) }
    )
    
    (var-set next-delegation-id (+ delegation-id u1))
    (ok delegation-id)
  )
)

(define-public (use-delegated-access (delegation-id uint) (proof-id uint))
  (let (
    (delegate tx-sender)
    (delegation-data (unwrap! (get-delegation delegation-id) err-delegation-not-found))
    (proof-data (unwrap! (get-proof-details proof-id) err-invalid-proof))
    (resource-id (get resource-id delegation-data))
    (resource-data (unwrap! (get-resource-info resource-id) err-not-registered))
  )
    (asserts! (is-eq delegate (get delegate delegation-data)) err-access-denied)
    (asserts! (is-delegation-valid delegation-id) err-delegation-expired)
    (asserts! (is-eq (get user proof-data) (get delegator delegation-data)) err-invalid-proof)
    (asserts! (get is-verified proof-data) err-invalid-proof)
    (asserts! (get is-active resource-data) err-access-denied)
    
    (map-set access-delegations
      { delegation-id: delegation-id }
      (merge delegation-data {
        uses-remaining: (- (get uses-remaining delegation-data) u1)
      })
    )
    
    (map-set resource-access
      { resource-id: resource-id }
      (merge resource-data {
        total-accesses: (+ (get total-accesses resource-data) u1)
      })
    )
    
    (ok true)
  )
)

(define-public (revoke-delegation (delegation-id uint))
  (let (
    (delegator tx-sender)
    (delegation-data (unwrap! (get-delegation delegation-id) err-delegation-not-found))
    (current-count (get active-delegations (get-user-delegation-count delegator)))
  )
    (asserts! (is-eq delegator (get delegator delegation-data)) err-access-denied)
    (asserts! (get is-active delegation-data) err-delegation-not-found)
    
    (map-set access-delegations
      { delegation-id: delegation-id }
      (merge delegation-data { is-active: false })
    )
    
    (map-set user-delegation-count
      { user: delegator }
      { active-delegations: (if (> current-count u0) (- current-count u1) u0) }
    )
    
    (ok true)
  )
)

(define-public (extend-delegation (delegation-id uint) (additional-blocks uint))
  (let (
    (delegator tx-sender)
    (delegation-data (unwrap! (get-delegation delegation-id) err-delegation-not-found))
    (new-expiry (+ (get expires-at delegation-data) additional-blocks))
  )
    (asserts! (is-eq delegator (get delegator delegation-data)) err-access-denied)
    (asserts! (get is-active delegation-data) err-delegation-expired)
    (asserts! (> additional-blocks u0) err-invalid-delegation)
    
    (map-set access-delegations
      { delegation-id: delegation-id }
      (merge delegation-data { expires-at: new-expiry })
    )
    
    (ok new-expiry)
  )
)

(define-public (update-delegation-max (new-max uint))
  (begin
    (asserts! (is-eq tx-sender contract-owner) err-owner-only)
    (asserts! (and (>= new-max u1) (<= new-max u20)) err-invalid-delegation)
    
    (var-set max-delegations-per-user new-max)
    (ok true)
  )
)

(define-public (start-session (proof-id uint) (duration uint))
  (let (
    (user tx-sender)
    (session-id (var-get next-session-id))
    (proof-data (unwrap! (get-proof-details proof-id) err-invalid-proof))
  )
    (asserts! (is-eq (get user proof-data) user) err-access-denied)
    (asserts! (get is-verified proof-data) err-invalid-proof)
    (asserts! (> duration u0) err-invalid-duration)
    (asserts! (>= stacks-block-height (+ (get created-at proof-data) (var-get proof-validity-duration))) err-proof-expired)
    
    (map-set user-sessions
      { user: user }
      {
        session-id: session-id,
        proof-id: proof-id,
        expires-at: (+ stacks-block-height duration),
        is-active: true
      }
    )
    
    (var-set next-session-id (+ session-id u1))
    (ok session-id)
  )
)

(define-public (renew-session (additional-blocks uint))
  (let (
    (user tx-sender)
  )
    (asserts! (> additional-blocks u0) err-invalid-duration)
    (match (map-get? user-sessions { user: user })
      session (begin
        (asserts! (get is-active session) err-invalid-session)
        (map-set user-sessions
          { user: user }
          (merge session {
            expires-at: (+ (get expires-at session) additional-blocks)
          })
        )
        (ok (get expires-at (unwrap-panic (map-get? user-sessions { user: user }))))
      )
      err-no-session
    )
  )
)

(define-public (end-session)
  (let (
    (user tx-sender)
  )
    (match (map-get? user-sessions { user: user })
      session (begin
        (map-set user-sessions
          { user: user }
          (merge session { is-active: false })
        )
        (ok true)
      )
      err-no-session
    )
  )
)
