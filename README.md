# scoped-publish

Publish a static folder (a landing page, a small site) into **one scoped folder** on a shared host over FTP/FTPS, without ever being able to touch anything else on the account.

Built for agencies and freelancers who host many client pages on one shared hosting account, where a mistyped path or a careless "sync" can overwrite another client's site.

- Zero dependencies (Python standard library only)
- Refuses to run on `/` or on shallow folders such as `/public_html`
- Uploads only what changed (SHA-256 manifest kept in the remote folder)
- `--prune` deletes **only files this tool uploaded earlier**, never files it did not create
- Never uploads `.env`, private keys, `.git`, `node_modules`, logs and similar
- Refuses symlinks and rejects a tampered remote manifest (path traversal safe)
- Credentials from environment variables only, FTPS by default
- `--dry-run` shows the plan, and works offline

## Install

```bash
pip install .
# or just run the single file:
python scoped_publish.py --help
```

Python 3.9 or newer.

## Usage

```bash
export SCOPED_PUBLISH_HOST=ftp.example.com
export SCOPED_PUBLISH_USER=deploy-user
export SCOPED_PUBLISH_PASSWORD='...'

# See what would happen
scoped-publish ./dist --remote-root /public_html/client-a --dry-run

# Publish
scoped-publish ./dist --remote-root /public_html/client-a

# Publish and remove files this tool uploaded before that no longer exist locally
scoped-publish ./dist --remote-root /public_html/client-a --prune
```

Extra ignore patterns: `--ignore "*.map" --ignore drafts`.

Plain, unencrypted FTP is blocked unless you pass `--allow-plain-ftp`.

## How the safety model works

| Risk | What the tool does |
| --- | --- |
| Wrong or empty remote path | Root must be absolute, at least two levels deep, and free of `..` |
| Overwriting another site | Every write goes through `safe_join`, which must stay under the root |
| Deleting files it does not own | `--prune` only deletes entries listed in its own manifest |
| Tampered manifest on the server | Every manifest entry is validated before use; a corrupt manifest aborts the run |
| Leaking secrets | Secret-looking files are ignored by default |
| Credentials in shell history | No password flag exists; use environment variables |

## Development

```bash
python -m unittest discover -s tests -v
```

The tests use an in-memory backend, so no FTP server is needed.

## License

MIT
