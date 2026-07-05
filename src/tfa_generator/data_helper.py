import json
import os
import os.path
import struct
from datetime import datetime
from datetime import timezone, timedelta
from hashlib import sha256

import iso8601
from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes


def locate_data_dir():
    """Find the default location of the data file.

    On Windows, this is "%HOMEDRIVE%%HOMEPATH%/.authenticator/".

    On OS X (Mac), this is "~/.authenticator/".

    On other Unix systems, this is "~/.authenticator/".
    """
    root_seed = "~"
    root = os.path.expanduser(root_seed)
    root = os.path.join(root, ".authenticator")
    if root_seed == root:
        raise SystemExit("Could not expand the path '~/.authenticator'")
    if not os.path.exists(root):
        os.mkdir(root, mode=0o755)
    return root


class DecryptionError(Exception):
    """Failed to decrypt the data."""
    pass


class FileCorruptionError(Exception):
    """HOTP data file is corrupted, unreadable."""
    pass


class ClientDataDecoder(json.JSONDecoder):
    """A JSONDecoder that recognizes ClientData objects in a JSON string."""

    def __init__(self, **kw_args):
        super().__init__()
        self._other_object_hook = None
        kw_args_new = kw_args.copy()
        if 'object_hook' in kw_args:
            self._other_object_hook = kw_args['object_hook']
        kw_args_new['object_hook'] = self._object_decode
        kw_args_new['strict'] = False

        self._decoder = json.JSONDecoder(**kw_args_new)

    def _object_decode(self, d):
        """
            Convert decoded JSON to a ClientData object.
        """
        if (isinstance(d, dict)) and ('clientId' in d):
            cd = ClientData(**d)
            return cd
        elif self._other_object_hook is not None:
            return self._other_object_hook(d)
        else:
            return d

    def decode(self, s):
        o = self._decoder.decode(s)
        return o


class ClientDataEncoder(json.JSONEncoder):
    def default(self, o):
        if ClientData.__name__ == o.__class__.__name__:
            return o.to_dict()
        else:
            return json.JSONEncoder.default(self, o)


class ClientData:
    __tz = None
    __utz = None

    @staticmethod
    def utz():
        """UTC time zone."""
        if ClientData.__utz is None:
            ClientData.__utz = timezone(timedelta(0))
        return ClientData.__utz

    @staticmethod
    def tz():
        """Local time zone."""
        if ClientData.__tz is None:
            lt = datetime.now()
            ut = datetime.utcnow()
            lt2 = datetime.now()
            if ut.second == lt2.second:
                lt = lt2

            lt = datetime(lt.year, lt.month, lt.day, lt.hour, lt.minute, lt.second)
            ut = datetime(ut.year, ut.month, ut.day, ut.hour, ut.minute, ut.second)

            # Get UTC offset as a timedelta object
            dt = ut - lt

            # Get UTC offset in minutes
            if 0 == dt.days:
                offset_minutes = dt.seconds // 60
            else:
                dt = lt - ut
                offset_minutes = dt.seconds // 60
                offset_minutes *= -1
            dt = timedelta(minutes=offset_minutes)
            ClientData.__tz = timezone(dt)

        return ClientData.__tz

    def _init_client_id(self, kw_args):
        if 'clientId' not in kw_args:
            raise ValueError("Need a clientId string.")
        self.__client_id = kw_args['clientId']
        if not isinstance(self.__client_id, str):
            raise TypeError("clientId must be a string.")
        if 0 == len(self.__client_id):
            raise ValueError("clientId must be a non-empty string.")

    def _init_shared_secret(self, kw_args):
        if 'sharedSecret' not in kw_args:
            raise ValueError("Need a sharedSecret string.")
        self.__shared_secret = kw_args['sharedSecret']
        if not ((isinstance(self.__shared_secret, str)) or
                (isinstance(self.__shared_secret, bytes))):
            raise TypeError(
                "sharedSecret must be a string or byte string.")
        if 0 == len(self.__shared_secret):
            raise ValueError(
                "sharedSecret must be a non-empty string or byte string.")

    def _init_counter_from_time(self, kw_args):
        self.__counter_from_time = True
        if 'counterFromTime' in kw_args:
            if not kw_args['counterFromTime']:
                self.__counter_from_time = False

    def _init_last_count(self, kw_args):
        self.__last_count = 0
        if 'lastCount' in kw_args:
            self.__last_count = int(kw_args['lastCount'])
        if 0 > self.__last_count:
            raise ValueError(
                "lastCount must be zero or a positive integer")

    def _init_last_count_update_time(self, kw_args):
        self.__last_count_update_time = datetime(
            1, 1, 1, 0, 0, 0, 0, ClientData.utz()).strftime(self._isoFmt)
        # Fix issue on some systems, e.g. Debian, where %Y doesn't zero-pad
        if self.__last_count_update_time[0:3] != "000":
            self.__last_count_update_time = "000" + \
                                            self.__last_count_update_time
        if 'lastCountUpdateTime' in kw_args:
            t = datetime.min
            v = kw_args['lastCountUpdateTime']
            if isinstance(v, datetime):
                t = v
            elif isinstance(v, str):
                t = iso8601.parse_date(v)
            else:
                raise TypeError(
                    "lastCountUpdateTime must be datetime object"
                    " or a datetime string")
            if t.tzinfo is None:
                t = t.replace(tzinfo=ClientData.utz())
            self.__last_count_update_time = t.strftime(self._isoFmt)
            # Fix issue on some systems, e.g. Debian, where %Y doesn't zero-pad
            tpadding = ""
            if 10 > t.year:
                tpadding = "000"
            elif 100 > t.year:
                tpadding = "00"
            elif 1000 > t.year:
                tpadding = "0"
            if "0" != self.__last_count_update_time[0:1]:
                self.__last_count_update_time = tpadding + \
                                                self.__last_count_update_time

    def _init_period(self, kw_args):
        self.__period = 30
        if 'period' in kw_args:
            p = int(kw_args['period'])
            if 0 >= p:
                raise ValueError("period must be a positive integer")
            self.__period = p

    def _init_password_length(self, kw_args):
        self.__password_length = 6
        if 'passwordLength' in kw_args:
            pwd_len = int(kw_args['passwordLength'])
            if (1 > pwd_len) or (10 < pwd_len):
                raise ValueError("passwordLength must be in the range [1,10]")
            self.__password_length = pwd_len

    def _init_tags(self, kw_args):
        self.__tags = []
        if 'tags' in kw_args:
            if (isinstance(kw_args['tags'], tuple) or
                    isinstance(kw_args['tags'], list)):
                for tag in kw_args['tags']:
                    if not isinstance(tag, str):
                        raise TypeError(
                            "tags must be a sequence of string values")
                    if 0 < len(tag):
                        self.__tags.append(tag)
            elif isinstance(kw_args['tags'], str):
                if 0 < len(kw_args['tags']):
                    self.__tags.append(kw_args['tags'])
            else:
                raise TypeError("tags must be a sequence of string values")

    def _init_note(self, kw_args):
        self.__note = ""
        if 'note' in kw_args:
            if not isinstance(kw_args['note'], str):
                raise TypeError("note must be a string")
            self.__note = kw_args['note']

    def __init__(self, **kw_args):
        """Constructor for ClientData object.

        Used by ClientDataDecoder, a JSONDecoder.

        Args:
            clientId: Required. A string to identify the client and server
                combination that this ClientData object represents. For
                example, an Amazon Web Services account 12345654321 and
                user what.me.worry might be identified by a client id of
                "12345654321@what.me.worry".
            sharedSecret: Required. The shared secret provided by the server
                when the HOTP configuration was created for the client. This
                is either a Base32 encoded string representing a byte string,
                or it is the byte string itself.
            counterFromTime: Default True. Whether to use a counter-based
                HOTP or to use a time-based HOTP.
            lastCount: Default 0. The counter used in the most recent
                counter-based HOTP calculation. Must be zero or a postive
                integer.
            lastCountUpdateTime: Default datetime.min. The time that the
                last_count was most recently changed.
            period: If time-based HOTP, default is 30; otherwise default is 0.
                This is the number of seconds in the period for which the
                HOTP is calculated. In the range (0, +infinity].
            passwordLength: Default is 6. The number of digits in the HOTP
                string. Must be in the range [1,10]
            tags: Default is an empty list. This is a list of strings that
                can be used to filter a collection of ClientData objects.
            note: Default is an empty string. This is just a freeform text
                field in which any notes about the client server HOTP
                combination can be supplied.

        """
        self._isoFmt = "%Y%m%dT%H%M%S%z"

        self._init_client_id(kw_args)
        self._init_shared_secret(kw_args)
        self._init_counter_from_time(kw_args)
        self._init_last_count(kw_args)
        self._init_last_count_update_time(kw_args)
        self._init_period(kw_args)
        self._init_password_length(kw_args)
        self._init_tags(kw_args)
        self._init_note(kw_args)

    def __str__(self):
        result = []
        result.append("client_id: '{0}'".format(self.__client_id))
        result.append("shared_secret: '{0}'".format(self.__shared_secret))
        result.append(
            "counter_from_time: {0}".format(self.__counter_from_time))
        result.append("last_count: {0}".format(self.__last_count))
        result.append("last_count_update_time: {0}".format(
            self.__last_count_update_time))
        result.append("period: {0}".format(self.__period))
        result.append("password_length: {0}".format(self.__password_length))
        result.append("tags: {0}".format(self.__tags))
        result.append("note: \"\"\"{0}\"\"\"".format(self.__note))
        return "\n".join(result)

    def __eq__(self, other):
        if type(self) != type(other):
            return False
        s_vars = vars(self)
        o_vars = vars(other)
        for v in vars(self):
            if s_vars[v] != o_vars[v]:
                print("unequal property {0}\n".format(v))
                if v.endswith("last_count_update_time"):
                    print("self: {0}\n".format(s_vars[v]))
                    print("othr: {0}\n".format(o_vars[v]))
                return False
        return True

    def __ne__(self, other):
        if type(self) != type(other):
            return True
        s_vars = vars(self)
        o_vars = vars(other)
        for v in vars(self):
            if s_vars[v] != o_vars[v]:
                return True
        return False

    def __repr__(self):
        result = []
        result.append(
            "ClientData(client_id='{0}',".format(self.__client_id))
        result.append(
            "shared_secret='{0}',".format(self.__shared_secret))
        result.append(
            "last_count_update_time='{0}')".format(
                self.__last_count_update_time))
        return ' '.join(result)

    def client_id(self):
        return self.__client_id

    def shared_secret(self):
        return self.__shared_secret

    def counter_from_time(self):
        return self.__counter_from_time

    def incremented_count(self):
        self.__last_count += 1

        # get the local time, with timezone
        now = datetime.now(ClientData.tz())
        self.set_last_count_update_time(now)
        return self.last_count()

    def last_count(self):
        return self.__last_count

    def last_count_update_time(self):
        return self.__last_count_update_time

    def set_last_count_update_time(self, update_time):
        if isinstance(update_time, datetime):
            self.__last_count_update_time = update_time.strftime(self._isoFmt)
            # Fix issue on some systems, e.g. Debian, where %Y doesn't zero-pad
            tpadding = ""
            if 10 > update_time.year:
                tpadding = "000"
            elif 100 > update_time.year:
                tpadding = "00"
            elif 1000 > update_time.year:
                tpadding = "0"
            if "0" != self.__last_count_update_time[0:1]:
                self.__last_count_update_time = tpadding + \
                                                self.__last_count_update_time
        else:
            self.__last_count_update_time = update_time

    def period(self):
        return self.__period

    def password_length(self):
        return self.__password_length

    def tags(self):
        return self.__tags[:]

    def note(self):
        return self.__note

    def to_dict(self):
        d = {'clientId': self.__client_id}
        d.update({'sharedSecret': self.__shared_secret})
        d.update({'counterFromTime': self.__counter_from_time})
        d.update({'lastCount': self.__last_count})
        d.update({'lastCountUpdateTime': self.__last_count_update_time})
        d.update({'period': self.__period})
        d.update({'passwordLength': self.__password_length})
        d.update({'tags': self.__tags})
        d.update({'note': self.__note})
        return d


class ClientFile:
    def __init__(self, passphrase):
        self.__key_stretches = 256 * 1024
        self.__magic_number = 0x7A6A5A4A
        self.__file_version = 1
        self.__key = self._produce_key(passphrase)
        self.__initialization_vector = self._produce_initialization_vector(self.__key)

    def _get_key_stretches(self):
        return self.__key_stretches

    def _decrypt(self, byte_string, strip_padding=True):
        backend = default_backend()
        cypher = Cipher(algorithms.AES(self.__key), modes.CBC(self.__initialization_vector), backend=backend)
        decryptor = cypher.decryptor()
        result = decryptor.update(byte_string) + decryptor.finalize()
        if strip_padding:
            result = result[:-result[-1]]
        return result

    def _encrypt(self, byte_string):
        backend = default_backend()
        cypher = Cipher(algorithms.AES(self.__key), modes.CBC(self.__initialization_vector), backend=backend)
        encryptor = cypher.encryptor()
        pad_length = 16 - (len(byte_string) % 16)
        byte_string += bytes([pad_length]) * pad_length
        result = encryptor.update(byte_string) + encryptor.finalize()
        return result

    def _produce_key(self, passphrase):
        pp = bytes(passphrase, 'utf-8')
        hash_alg = sha256(pp)
        for i in range(self._get_key_stretches()):
            d = hash_alg.digest()
            hash_alg.update(d + pp)
        return hash_alg.digest()

    @staticmethod
    def _produce_initialization_vector(key):
        b = key[31] & 0x0F
        e = b + 16
        iv = key[b:e]
        return iv

    def _validate_header(self, cleartext_header, decrypted_header):
        magic_number1 = struct.unpack("!I", decrypted_header[:4])[0]
        magic_number2 = struct.unpack("!I", decrypted_header[12:])[0]
        if (self.__magic_number != magic_number1 or
                self.__magic_number != magic_number2):
            raise DecryptionError()
        if cleartext_header != decrypted_header:
            raise FileCorruptionError()

    def load(self, filepath):
        """
            Load ClientData objects from encrypted file.
        """
        cypher_text = b''
        with open(filepath, 'rb') as f:
            header = f.read(16)
            cypher_text = f.read()
        data = self._decrypt(cypher_text)
        decrypted_header = data[:16]
        self._validate_header(header, decrypted_header)
        plain_text = str(data[16:], 'utf-8')
        cds = json.loads(plain_text, cls=ClientDataDecoder)
        if cds is None:
            cds = []
        return cds

    def save(self, filepath, client_data_list, new_passphrase=None):
        """
            Store ClientData objects into encrypted file.
        """
        plain_text = json.dumps(
            client_data_list,
            sort_keys=True,
            indent=4,
            separators=(',', ': '),
            cls=ClientDataEncoder
        )
        header = b''.join([
            struct.pack("!I", self.__magic_number),
            struct.pack("!I", self.__file_version),
            struct.pack("!I", self.__key_stretches),
            struct.pack("!I", self.__magic_number)])
        data = b''.join([
            header,
            bytes(plain_text, 'utf-8')])
        if new_passphrase is not None:
            self.__key = self._produce_key(new_passphrase)
            self.__initialization_vector = self._produce_initialization_vector(self.__key)
        cypher_text = self._encrypt(data)
        with open(filepath, 'wb') as f:
            f.write(header)
            f.write(cypher_text)

    def validate(self, filepath):
        """
            Decrypt the initial part of the file and validate it to ensure the
            passphrase is correct.
        """
        header_bytes = b''
        cypher_bytes = b''
        with open(filepath, 'rb') as f:
            header_bytes = f.read(16)
            cypher_bytes = f.read(16)
        data = self._decrypt(cypher_bytes, strip_padding=False)
        try:
            self._validate_header(header_bytes, data)
        except DecryptionError:
            return False
        return True
