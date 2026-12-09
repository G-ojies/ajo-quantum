use anchor_lang::prelude::*;

#[error_code]
pub enum AjoqError {
    #[msg("Members must be 2 to 8 and the threshold 1 to members")]
    BadParams,
    #[msg("The circle has already started")]
    AlreadyStarted,
    #[msg("The circle has not started")]
    NotStarted,
    #[msg("The circle is full")]
    Full,
    #[msg("Already a member")]
    AlreadyMember,
    #[msg("Not a member of this circle")]
    NotMember,
    #[msg("Key chunks must be written in order and fit 897 bytes")]
    BadChunk,
    #[msg("The key is already bound")]
    AlreadyBound,
    #[msg("The full 897-byte key has not been written yet")]
    KeyIncomplete,
    #[msg("The key is not a valid Falcon-512 public key")]
    BadKey,
    #[msg("This key does not match the hash the circle voted for")]
    WrongRotationKey,
    #[msg("Falcon-512 signature is malformed or does not verify")]
    BadSignature,
    #[msg("Member has not bound a Falcon key")]
    KeyNotBound,
    #[msg("Not every member has bound a Falcon key")]
    KeysMissing,
    #[msg("Not enough members")]
    TooFewMembers,
    #[msg("Already paid this round")]
    AlreadyPaid,
    #[msg("Not everyone has paid this round")]
    NotAllPaid,
    #[msg("This is not the member to be paid this round")]
    WrongPayee,
    #[msg("Member's Ed25519 signature is required until the circle is post-quantum only")]
    Ed25519Required,
    #[msg("Signed claim has expired or its window is too long")]
    Expired,
    #[msg("The circle has finished")]
    Finished,
    #[msg("Already approved")]
    AlreadyApproved,
    #[msg("The proposal has already been executed")]
    AlreadyExecuted,
    #[msg("Not enough approvals")]
    NotEnoughApprovals,
    #[msg("Wrong account passed")]
    WrongAccount,
    #[msg("Arithmetic overflow")]
    Overflow,
}
