# Commands

Everything that the program `iams` can do. `iams COMMAND --help` says more about each.

```text
iams serve            -c iams.toml   run the server
iams front            -c front.toml  only the server, on a machine without keys
iams link-key         FILE           generate the key for the connection between the two, or show its public part
iams check-config     -c iams.toml   say whether IAMS would start with this file, and point out what weakens it
iams hash-password                   Argon2id hash a password from stdin
iams new-client-secret               generate a client secret + hash
iams new-client-key   FILE           generate a key for an application, which stays there
iams new-provisioning-token NAME     generate a token for a system that says who works there
iams test-email       -c iams.toml --to ADDRESS   check the [email] settings
iams download-breached-passwords OUT    fetch the Have I Been Pwned list
iams import-breached-passwords IN OUT   make a fast list from a plain or HIBP text file
iams keys rotate      -c iams.toml   new key for tokens (the old one is trusted for a week; --forget-older: no more)
iams audit verify     -c iams.toml   verify the audit hash chain
iams collector serve  -c collector.toml   keep the audit logs of other machines
iams collector key | new-reader-key | instance   what to fill in, on each side
iams collector read | verify | prove | check-proof | witness   read and check what it has
iams decoy secret     -c iams.toml --place NAME   a secret that raises an alarm when somebody tries it
iams decoy accounts   -c iams.toml   which accounts are decoys
iams enable-account   -c iams.toml USERNAME   enable an account when no administrator can (IAMS must be stopped)
iams administrators   -c iams.toml   who is an administrator, and which operators have approved it (--accept: ask them; IAMS must be stopped)
iams let-in           -c iams.toml USERNAME   a link for a new password, when the owner can't get in (IAMS must be stopped)
iams backup new-key   FILE           generate a recovery key, which opens backups (--passphrase: and takes one)
iams backup create    -c iams.toml TO   make a backup: a new file, or in a folder (IAMS can go on)
iams backup check     FILE --key KEY    open a backup, and say what is in it and what isn't
iams backup restore   -c iams.toml FILE --key KEY --digest SHA256   go on from a backup, on an empty machine
                      --new-master-key          and nothing that comes from the old key counts any more
iams operator new-key FILE           a key for somebody who approves commands, on their own computer
iams operator approve --key KEY      read what somebody wants to do on the server, and approve it
iams operator list | change          -c iams.toml   who approves commands, and go by others from now on
iams instance key | list             -c iams.toml   the key of this instance, and which ones the operators have approved
iams instance add | remove KEY...    -c iams.toml   another one counts, or one doesn't any more, at all instances within seconds
iams replace-master-key -c iams.toml   after the theft of the master key: no instance trusts it any more, and IAMS goes on with a new one here
                      --intruder-since TIME | --nobody-was-in   (IAMS must be stopped here)
iams take-back        -c iams.toml --intruder-since TIME   after a break-in: list what was changed since, and undo it with --accept (IAMS must be stopped)
iams check-isolation  -c iams.toml   try what an intruder in the server would try
iams check-hardware                  what this machine can do, and the password settings that fit
iams find-secrets     PATH...        look for API keys, tokens and passwords in files
iams prepare-database -c iams.toml --role ROLE   update the tables, give ROLE only the rights it needs
iams sign-records     -c iams.toml   show what is in the store without a signature, and what is missing (--accept: sign and create it)
iams keeper-key       FILE           an identity for this instance, if it isn't to be in its data folder
```

Only for the [experiment with several key keepers](QUORUM.md):

```text
iams quorum-status    -c iams.toml   what this machine could do for it
iams quorum-key       FILE --purpose PURPOSE   a key for the service that puts things in order, or one that signs
iams quorum-journal   JOURNAL        shorten the journal of a stopped voter, or repair one after a crash
```
