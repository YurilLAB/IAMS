DECLARE
    -- Authentication state is operational. Preserve every other field,
    -- including new fields, by comparing the complete remaining object.
    counters CONSTANT text[] := ARRAY[
        'version', 'updated_at', 'last_use', 'card', 'pending_attempts',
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
           AND (NEW.data #>> '{card,serial}')::bigint >= (OLD.data #>> '{card,serial}')::bigint
           AND (new_step > old_step OR (
               NEW.data -> 'card' = OLD.data -> 'card'
               AND NEW.data -> 'last_use' IS NOT DISTINCT FROM OLD.data -> 'last_use'
           )) THEN
            RETURN NEW;
        END IF;
    END IF;
    RAISE EXCEPTION 'not an authentication update' USING ERRCODE = '42501';
END
