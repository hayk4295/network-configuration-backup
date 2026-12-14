# Network Configuration Backup

Keep local, named versions of already sanitized switch and router configuration
exports. Verify a saved snapshot before trusting it, and report where two
versions differ without printing any configuration lines. There are no device
sessions, restores, configuration writes, or network calls.

Requires Python 3.10+ on Linux or macOS and a filesystem supporting hard links.
Run from this directory:

    python backup.py --store history snapshot access-sw before access-sw-before.txt
    python backup.py --store history snapshot access-sw after access-sw-after.txt
    python backup.py --store history list access-sw
    python backup.py --store history verify access-sw before
    python backup.py --store history diff access-sw before after

The comparison reports line positions and counts for two changes: the port
description and access VLAN. Positions are one-based. A zero count indicates an
insertion point on that side. Changing only line endings may change the
checksum without producing a line difference. Exit codes are 0 for success or
identical bytes, 1 for a byte difference, and 2 for an invalid request,
unreadable snapshot, checksum failure, or duplicate version.

A snapshot is an unencrypted JSON record containing the sanitized text and its
SHA-256 digest. Newly created stores and files are owner-only on POSIX; use a
trusted private directory and keep it out of Git, including when you pick a
different store name. The tool rejects some common credential markers, but
cannot reliably sanitize vendor configs. Review exports and remove all secrets
and sensitive details before importing. Checksums detect accidental corruption;
they are not signatures and do not prove who made a change.

## Practice

Copy the after file and add a harmless comment line. Save it as version
`after-note` and compare `after` to it. Does the report show one insertion?
Try saving the same version again and confirm the old snapshot remains intact.

    python -m unittest -v
