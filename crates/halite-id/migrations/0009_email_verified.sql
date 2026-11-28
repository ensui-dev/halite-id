-- Whether a user's email address is vouched for. Addresses entered by an admin are;
-- an address a user sets themselves isn't (Halite ID can't send a verification link
-- yet), so apps that link accounts by verified email can't be tricked by a self-chosen
-- address. Sent to apps as the email_verified claim.
ALTER TABLE users ADD COLUMN email_verified INTEGER NOT NULL DEFAULT 1;
