DECLARE
    -- Authentication state is operational. Preserve every other field,
    -- including new fields, by comparing the complete remaining object.
    counters CONSTANT text[] := ARRAY[
        'version', 'updated_at', 'pending_attempts',
        'pending_since', 'failed_logins', 'wrong_codes', 'code_lockouts',
        'locked_until', 'held_back'
    ];
    old_step bigint;
    new_step bigint;
    old_lock bigint;
    new_lock bigint;
    now_at bigint;
BEGIN
    IF TG_TABLE_NAME = 'auth_codes' THEN
        IF NOT OLD.used AND NEW.used AND
           (to_jsonb(OLD) - 'used') = (to_jsonb(NEW) - 'used') THEN
            RETURN NEW;
        END IF;
    ELSIF TG_TABLE_NAME = 'refresh_tokens' THEN
        IF NOT OLD.consumed AND NEW.consumed AND NOT OLD.revoked AND
           (to_jsonb(OLD) - 'consumed') = (to_jsonb(NEW) - 'consumed') THEN
            RETURN NEW;
        END IF;
        IF NOT OLD.revoked AND NEW.revoked AND
           (to_jsonb(OLD) - 'revoked') = (to_jsonb(NEW) - 'revoked') THEN
            RETURN NEW;
        END IF;
    ELSIF TG_TABLE_NAME = 'refresh_families' THEN
        -- Advance a live series or terminate it, never both.
        IF NOT OLD.ended AND (NOT NEW.ended OR
           (to_jsonb(OLD) - 'ended') = (to_jsonb(NEW) - 'ended')) THEN
            RETURN NEW;
        END IF;
    ELSIF TG_TABLE_NAME = 'releases' THEN
        -- Closing a login freezes its proof and application state.
        IF OLD.end_id IS NULL AND (NEW.end_id IS NULL OR
           (to_jsonb(OLD) - 'end_id' - 'ending') =
           (to_jsonb(NEW) - 'end_id' - 'ending')) THEN
            RETURN NEW;
        END IF;
    ELSIF TG_TABLE_NAME = 'users' THEN
        old_step := coalesce((OLD.data #>> '{mfa,totp,last_used_step}')::bigint, -1);
        new_step := coalesce((NEW.data #>> '{mfa,totp,last_used_step}')::bigint, -1);
        old_lock := coalesce((OLD.data ->> 'locked_until')::bigint, 0);
        new_lock := coalesce((NEW.data ->> 'locked_until')::bigint, 0);
        now_at := floor(extract(epoch FROM clock_timestamp()))::bigint;
        IF (to_jsonb(OLD) - 'data' - 'version') = (to_jsonb(NEW) - 'data' - 'version')
           AND NEW.version = OLD.version + 1
           AND (NEW.data ->> 'version')::bigint = NEW.version
           AND ((OLD.data - counters) #- '{mfa,totp,last_used_step}')
             = ((NEW.data - counters) #- '{mfa,totp,last_used_step}')
           AND new_step >= old_step
           AND (old_lock <= now_at OR (new_lock >= old_lock AND new_step = old_step))
           AND (OLD.data ->> 'held_back' IS NULL
                OR OLD.data -> 'held_back' = NEW.data -> 'held_back')
           AND (NEW.data ->> 'updated_at')::bigint >= (OLD.data ->> 'updated_at')::bigint
           -- Personal TOTP uses 30-second steps and one adjacent step.
           -- As in the Porter, allow five seconds of clock and IPC delay.
           -- Counter updates cannot install a different card or last_use.
           AND (new_step = old_step OR (
               new_step BETWEEN (now_at - 5) / 30 - 1 AND (now_at + 5) / 30 + 1
               AND OLD.data ->> 'locked_until' IS NULL
               -- Others may be trying at the same moment. Theirs go on counting.
               AND (OLD.data ->> 'pending_attempts')::bigint >= 1
               AND (NEW.data ->> 'pending_attempts')::bigint
                   = (OLD.data ->> 'pending_attempts')::bigint - 1
               AND NEW.data ->> 'pending_since' IS NOT DISTINCT FROM
                   CASE WHEN (NEW.data ->> 'pending_attempts')::bigint = 0 THEN NULL
                        ELSE OLD.data ->> 'pending_since' END
               AND (NEW.data ->> 'updated_at')::bigint BETWEEN now_at - 5 AND now_at + 5
               AND (NEW.data ->> 'updated_at')::bigint
                   - (OLD.data ->> 'pending_since')::bigint BETWEEN 0 AND 60
           )) THEN
            RETURN NEW;
        END IF;
    END IF;
    RAISE EXCEPTION 'not an authentication update' USING ERRCODE = '42501';
END
