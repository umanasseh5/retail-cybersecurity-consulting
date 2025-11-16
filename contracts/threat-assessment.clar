(define-constant ERR-UNAUTHORIZED (err u1))
(define-constant ERR-INVALID-ASSESSMENT (err u2))
(define-constant ERR-INVALID-AMOUNT (err u3))
(define-constant ERR-ASSESSMENT-COMPLETE (err u4))
(define-constant ERR-INSUFFICIENT-BALANCE (err u5))
(define-constant ERR-INVALID-RISK-LEVEL (err u6))

(define-data-var next-assessment-id uint u0)
(define-data-var protocol-fee-basis-points uint u300)

(define-map assessments
  { assessment-id: uint }
  {
    retailer: principal,
    facility-address: (string-ascii 100),
    assessment-date: uint,
    risk-level: uint,
    threat-count: uint,
    remediation-cost: uint,
    status: uint,
    completion-date: uint
  }
)

(define-map threat-findings
  { assessment-id: uint, threat-index: uint }
  {
    threat-category: uint,
    severity: uint,
    remediation-priority: uint,
    estimated-cost: uint,
    resolved: bool
  }
)

(define-map retailer-balances
  { retailer: principal }
  { balance: uint }
)

(define-map consultant-assignments
  { assessment-id: uint }
  {
    consultant: principal,
    assigned-date: uint,
    completion-target: uint,
    fee-amount: uint
  }
)

(define-public (deposit (amount uint))
  (begin
    (asserts! (> amount u0) ERR-INVALID-AMOUNT)
    (map-set retailer-balances
      { retailer: tx-sender }
      { balance: (+ (default-to u0 (get balance (map-get? retailer-balances { retailer: tx-sender }))) amount) }
    )
    (ok true)
  )
)

(define-public (create-assessment
  (facility-address (string-ascii 100))
  (initial-fee uint)
)
  (begin
    (asserts! (> (string-len facility-address) u0) ERR-INVALID-ASSESSMENT)
    (asserts! (> initial-fee u0) ERR-INVALID-AMOUNT)
    (asserts! (>= (default-to u0 (get balance (map-get? retailer-balances { retailer: tx-sender }))) initial-fee) ERR-INSUFFICIENT-BALANCE)
    
    (let ((assessment-id (var-get next-assessment-id)))
      (map-set assessments
        { assessment-id: assessment-id }
        {
          retailer: tx-sender,
          facility-address: facility-address,
          assessment-date: block-height,
          risk-level: u0,
          threat-count: u0,
          remediation-cost: u0,
          status: u0,
          completion-date: u0
        }
      )
      
      (map-set retailer-balances
        { retailer: tx-sender }
        { balance: (- (default-to u0 (get balance (map-get? retailer-balances { retailer: tx-sender }))) initial-fee) }
      )
      
      (var-set next-assessment-id (+ assessment-id u1))
      (ok assessment-id)
    )
  )
)

(define-public (add-threat-finding
  (assessment-id uint)
  (threat-category uint)
  (severity uint)
  (remediation-priority uint)
  (estimated-cost uint)
)
  (begin
    (asserts! (and (<= severity u5) (>= severity u1)) ERR-INVALID-RISK-LEVEL)
    (let ((assessment (unwrap! (map-get? assessments { assessment-id: assessment-id }) ERR-INVALID-ASSESSMENT)))
      (asserts! (is-eq (get retailer assessment) tx-sender) ERR-UNAUTHORIZED)
      (asserts! (is-eq (get status assessment) u0) ERR-ASSESSMENT-COMPLETE)
      
      (let ((threat-index (get threat-count assessment)))
        (map-set threat-findings
          { assessment-id: assessment-id, threat-index: threat-index }
          {
            threat-category: threat-category,
            severity: severity,
            remediation-priority: remediation-priority,
            estimated-cost: estimated-cost,
            resolved: false
          }
        )
        
        (map-set assessments
          { assessment-id: assessment-id }
          (merge assessment {
            threat-count: (+ threat-index u1),
            remediation-cost: (+ (get remediation-cost assessment) estimated-cost)
          })
        )
        (ok threat-index)
      )
    )
  )
)

(define-public (assign-consultant
  (assessment-id uint)
  (consultant principal)
  (fee-amount uint)
  (completion-target uint)
)
  (begin
    (asserts! (> fee-amount u0) ERR-INVALID-AMOUNT)
    (let ((assessment (unwrap! (map-get? assessments { assessment-id: assessment-id }) ERR-INVALID-ASSESSMENT)))
      (asserts! (is-eq (get retailer assessment) tx-sender) ERR-UNAUTHORIZED)
      (asserts! (>= (default-to u0 (get balance (map-get? retailer-balances { retailer: tx-sender }))) fee-amount) ERR-INSUFFICIENT-BALANCE)
      
      (map-set consultant-assignments
        { assessment-id: assessment-id }
        {
          consultant: consultant,
          assigned-date: block-height,
          completion-target: completion-target,
          fee-amount: fee-amount
        }
      )
      
      (map-set retailer-balances
        { retailer: tx-sender }
        { balance: (- (default-to u0 (get balance (map-get? retailer-balances { retailer: tx-sender }))) fee-amount) }
      )
      (ok true)
    )
  )
)

(define-public (mark-threat-resolved
  (assessment-id uint)
  (threat-index uint)
)
  (begin
    (let ((
      assessment (unwrap! (map-get? assessments { assessment-id: assessment-id }) ERR-INVALID-ASSESSMENT))
      (finding (unwrap! (map-get? threat-findings { assessment-id: assessment-id, threat-index: threat-index }) ERR-INVALID-ASSESSMENT))
    )
      (asserts! (is-eq (get retailer assessment) tx-sender) ERR-UNAUTHORIZED)
      
      (map-set threat-findings
        { assessment-id: assessment-id, threat-index: threat-index }
        (merge finding { resolved: true })
      )
      (ok true)
    )
  )
)

(define-read-only (get-assessment (assessment-id uint))
  (map-get? assessments { assessment-id: assessment-id })
)

(define-read-only (get-threat-finding (assessment-id uint) (threat-index uint))
  (map-get? threat-findings { assessment-id: assessment-id, threat-index: threat-index })
)

(define-read-only (get-retailer-balance (retailer principal))
  (default-to u0 (get balance (map-get? retailer-balances { retailer: retailer })))
)

(define-read-only (get-consultant-assignment (assessment-id uint))
  (map-get? consultant-assignments { assessment-id: assessment-id })
)

