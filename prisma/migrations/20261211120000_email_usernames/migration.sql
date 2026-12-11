-- Preserve user IDs, credentials and secret ownership. Never merge accounts.
-- Canonical email collisions fail the transaction and require operator review.
BEGIN TRANSACTION;
UPDATE "user" SET "username" = char(1) || "id";
UPDATE "user" SET "email" = lower(trim("email")),
    "username" = lower(trim("email")), "displayUsername" = lower(trim("email"));
CREATE TRIGGER user_email_username_insert BEFORE INSERT ON "user"
WHEN NEW."username" IS NOT NEW."email" OR NEW."email" != lower(trim(NEW."email"))
BEGIN
    SELECT RAISE(ABORT, 'Username must equal the canonical email address');
END;
CREATE TRIGGER user_email_username_update BEFORE UPDATE OF "username", "email" ON "user"
WHEN NEW."username" IS NOT NEW."email" OR NEW."email" != lower(trim(NEW."email"))
BEGIN
    SELECT RAISE(ABORT, 'Username must equal the canonical email address');
END;
COMMIT;
