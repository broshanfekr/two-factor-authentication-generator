import datetime
import hashlib
import hmac
import time

from .secrets import normalize_secret

DIGEST_MAP = {
    "SHA1": hashlib.sha1,
    "SHA256": hashlib.sha256,
    "SHA512": hashlib.sha512,
}


class HOTP:
    """HMAC-based One-Time Password generator (RFC 4226)."""

    def __init__(
            self,
            secret: str,
            digits: int = 6,
            digest: str = "SHA1"
    ):
        if digest.upper() not in DIGEST_MAP:
            raise ValueError(f"Unsupported digest: {digest}")
        if digits < 6 or digits > 10:
            raise ValueError("digits must be between 6 and 10")

        self.secret = secret
        self.digits = digits
        self.digest_name = digest.upper()
        self._digest = DIGEST_MAP[self.digest_name]
        self._key = normalize_secret(secret)

    @staticmethod
    def hash_from_hmac(input_hmac):
        """
            Get a 4-byte hash from the HMAC.
        """
        if not isinstance(input_hmac, bytes):
            raise TypeError('hmac must be a byte string')
        if len(input_hmac) != 20:
            raise ValueError('hmac must be a byte string of length 20')

        # offset = int("0" + hex(hmac[-1])[-1], 16)
        offset = input_hmac[-1] & 0x0F

        # Get the 4 bytes starting at the offset
        chunk = input_hmac[offset:(offset + 4)]

        # Set the first bit of truncatedHash to zero
        truncated_hash = bytes([chunk[0] & 127]) + chunk[1:]
        return truncated_hash

    @staticmethod
    def num_to_counter(num):
        """
            Create an 8-byte counter suitable for HMAC generation.
        """
        s_hex = hex(int(num))[2:]
        l_hex = len(s_hex)
        s_hex = ('0' * (16 - l_hex)) + s_hex
        ba_counter = bytes.fromhex(s_hex)
        return ba_counter

    def code_from_hash(self, truncated_hash):
        """
        Generate a numeric code, the OTP, given a truncated hash.
        """

        int_hash = int.from_bytes(truncated_hash, 'big', signed=False)
        code = int_hash % (10 ** self.digits)
        return str(code).zfill(self.digits)

    def counter_from_time(self, period=30):
        """
        Create an 8-byte counter suitable for HMAC generation from
        current time.
        """
        # make sure period is an integer
        period = int(period)
        if 0 >= period:
            raise ValueError('period must be positive integer')

        local_now = datetime.datetime.now()
        seconds_now = time.mktime(local_now.timetuple())
        intervals = seconds_now // period
        remaining_seconds = seconds_now - (intervals * period)
        counter = self.num_to_counter(intervals)
        return counter, remaining_seconds

    def generate_hmac(self, secret_key, counter):
        """
            Create a 160-bit HMAC from secret and counter.
        """
        my_hmac = hmac.new(secret_key, counter, self._digest)
        generated_hash = my_hmac.digest()
        return generated_hash

    def generate_code_from_time(self, period=30):
        """
            Produce the time-based OTP given a secret key.

        Args:
            secret_key: The shared secret between the client and server. This
                can be either a string containing the secret in base32
                encoding, or a unencoded byte string. RFC4648 recommends the
                secret be a minimum of 20 bytes in length.
            period: The size, in seconds, of the period used to calculate the
                counter value from the current time.

        Returns:
            A tuple containing:
                * The time-based OTP, as a string of digits.
                * The integer number of seconds remaining in the current
                  interval.
        """
        # make sure period is an integer
        period = int(period)
        if 0 >= period:
            raise ValueError('period must be positive integer')

        # message := current Unix time ÷ 30
        message, remaining_seconds = self.counter_from_time(period=period)

        # hash := HMAC-SHA1(key, message)
        generated_hmac = self.generate_hmac(self._key, message)
        truncated_hash = self.hash_from_hmac(generated_hmac)
        code_string = self.code_from_hash(truncated_hash)
        return code_string, int(period - remaining_seconds)
