"""Generate a synthetic profile for an inert, opaque fixture."""
import hashlib
import json
from pathlib import Path

folder = Path('demo')
folder.mkdir(exist_ok=True)
data = b'Cryptoscope demonstration fixture\n'
(folder / 'fixture.bin').write_bytes(data)
(folder / 'profile.json').write_text(json.dumps({
    'sha256': hashlib.sha256(data).hexdigest(),
    'minimum_tls': '1.2',
    'peer_verification': True,
    'hostname_verification': False,
}, indent=2))
