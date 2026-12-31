"""VAULT4: the next vault file format. Nothing in the running app uses it yet."""
from .codec import (Opened, change_passphrase, create, may_replace, open_with_key, open_with_passphrase, peek,
                    rotate, save)
from .entries import new_entry
from .keys import KdfParams, server_auth
from .layout import PREFIX, not_older
