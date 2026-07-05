import datetime
import getpass
import os.path
import re
import sys

import pyperclip

from .argparser import authenticator_argparser
from .data_helper import ClientFile, ClientData
from .data_helper import locate_data_dir
from .hotp import HOTP
from .secrets import normalize_secret


class CLI:
    """Command Line Interface."""

    def __init__(self, args):
        self.__iso_fmt = "%Y%m%dT%H%M%S%z"
        self.__std_fmt = "%Y-%m-%d %H:%M:%S %z"

        self.__passphrase = None
        self.__new_passphrase = None
        self.__shared_secret = None
        self.__data_dir = locate_data_dir()
        self.__data_file = os.path.join(self.__data_dir, 'authenticator.data')
        self.__re_client_id_pattern = None
        self.__raw_client_id_pattern = None

        self.parser = authenticator_argparser()
        self.args = self.parser.parse_args(args)
        self.create_data_file()
        self.prompt_for_secrets()

    def create_data_file(self):
        if 'subcmd' not in dir(self.args):
            return
        if 'info' == self.args.subcmd:
            return

        if os.path.exists(self.__data_file):
            return

        if 'add' != self.args.subcmd:
            print("No data file was found; cannot complete request.")
            return

        prompt = (
                "No data file was found." +
                " Do you want to create your data file?")
        r = self._query_prompt(prompt)
        if r == 'yes':
            self._capture_passphrase()
            if self.__passphrase is not None:
                self.__cf = ClientFile(self.__passphrase)
                self.__cf.save(self.__data_file, [])

    @staticmethod
    def _query_prompt(
            prompt_statement,
            possible_values=('yes', 'no'),
            default_value_index=0
    ):
        prompt = "{0} ({1}) [{2}]: ".format(
            prompt_statement,
            "|".join(possible_values),
            possible_values[default_value_index]
        )
        print(prompt, end="", flush=True)
        r = sys.stdin.readline().strip()
        if 0 == len(r):
            r = possible_values[default_value_index]
        while r not in possible_values:
            print("Bad input. Please respond with one of: {0}".format(", ".join(possible_values)))
            print(prompt, end="", flush=True)
            r = sys.stdin.readline().strip()
            if 0 == len(r):
                r = possible_values[default_value_index]
        return r

    def prompt_for_secrets(self):
        """Prompt for passphrase and, if an 'add', the shared secret."""
        if 'subcmd' not in dir(self.args):
            return

        # Get the passphrase, if needed for this subcommand
        if self.args.subcmd in ('add', 'delete', 'generate', 'list', 'set'):
            self._query_passphrase()
            if self.__passphrase is None:
                return

        # Get the new passphrase, if changing the passphrase
        if (('set' == self.args.subcmd) and
                ('passphrase' == self.args.subsubcmd)):
            self._capture_passphrase(True)
            if self.__new_passphrase is None:
                return

        # Get the shared secret, if needed for this subcommand
        if 'add' == self.args.subcmd:
            self._query_shared_secret()

    def _query_passphrase(self):
        first_time = True
        while self.__passphrase is None:
            if not first_time:
                print("Passphrase is incorrect. Try again.")
            first_time = False
            pp = getpass.getpass("Enter passphrase: ", stream=sys.stdout)
            pp = pp.strip()

            # If no passphrase, then get out
            if 0 == len(pp):
                return

            # Verify the passphrase
            cf = ClientFile(pp)
            if cf.validate(self.__data_file):
                self.__passphrase = pp
                self.__cf = cf

    def _query_shared_secret(self):
        while self.__shared_secret is None:
            print("Enter shared secret: ", end="", flush=True)
            ss = sys.stdin.readline().strip()
            if 0 == len(ss):
                return
            # remove whitespace and make uppercase
            ss = "".join(ss.split()).upper()
            try:
                normalize_secret(ss)
            except Exception as e:
                print("Invalid shared secret string. {0}.".format(e))
                continue
            self.__shared_secret = ss

    def _capture_passphrase(self, is_new=False):
        infix_prompt = "new " if is_new else ""
        pp1 = None
        pp2 = None
        first_time = True
        while (pp1 is None or
               pp2 is None or
               pp1 != pp2):
            if not first_time:
                print("Passphrases do not match. Try again.")
            first_time = False

            # Prompt for new passphrase
            pp1 = getpass.getpass("Enter {0}passphrase: ".format(infix_prompt))
            pp1 = pp1.strip()
            # If no passphrase, then get  out
            if 0 == len(pp1):
                return

            # Prompt to confirm passphrase
            pp2 = getpass.getpass("Confirm {0}passphrase: ".format(infix_prompt))
            pp2 = pp2.strip()
            # If no passphrase, then get  out
            #
            if 0 == len(pp2):
                return
        if is_new:
            self.__new_passphrase = pp1
        else:
            self.__passphrase = pp1

    def execute(self):
        if self.args.showVersion:
            self._show_version()
            return

        if self.args.subcmd not in ('add', 'generate'):
            print("'{0}' is not implemented.".format(self.args.subcmd))
            return

        if self.args.subcmd == 'set':
            if self.args.subsubcmd not in ('passphrase', 'clientid'):
                print("'set {0}' is not implemented.".format(self.args.subsubcmd))
                return

        if self.__cf is None:
            return

        # Execute the subcmd (that needs access to the file)
        #
        self._execute_subcmd()

    def _execute_subcmd(self):
        """Execute the subcmd (that needs file access)."""
        if self.args.subcmd == 'add':
            self._execute_add()
        elif self.args.subcmd == 'generate':
            self._execute_generate()
        else:
            print("'{0}' is not implemented.".format(self.args.subcmd))

    def _execute_add(self):
        cd = self._make_client_data()
        try:
            self._add_client_data_to_file(cd)
        except:
            print("Add failed. That configuration already exists.")
            return
        print("OK")

    def _execute_generate(self):
        self._generate(self.args.clientIdPattern)

    def _make_client_data(self):
        cd_args = {
            'clientId': self.args.clientIdToAdd,
            'sharedSecret': self.__shared_secret
        }
        if self.args.period is not None:
            cd_args['period'] = self.args.period
        if self.args.passwordLength is not None:
            cd_args['passwordLength'] = self.args.passwordLength
        cd = ClientData(**cd_args)
        return cd

    def _add_client_data_to_file(self, cd_new):
        cds_existing = self.__cf.load(self.__data_file)
        for cd_existing in cds_existing:
            if cd_new.client_id() == cd_existing.client_id():
                raise ValueError(f"Configuration already exists.")
        cds_new = cds_existing[:]
        now = datetime.datetime.now(ClientData.tz())
        if not cd_new.counter_from_time():
            cd_new.set_last_count_update_time(now.strftime(self.__iso_fmt))
        cds_new.append(cd_new)
        self.__cf.save(self.__data_file, cds_new)

    @staticmethod
    def _generate_once(cd):
        expiration_guard = 10 ** 6
        most_recent_expiration = expiration_guard  # pretty big

        hotp = HOTP(cd.shared_secret(), digits=cd.password_length())
        code_string, remaining_seconds = hotp.generate_code_from_time(
            period=cd.period()
        )
        if remaining_seconds < most_recent_expiration:
            most_recent_expiration = remaining_seconds
        print("{0}: {1} (expires in {2} seconds)".format(cd.client_id(), code_string, remaining_seconds))

        if expiration_guard == most_recent_expiration:
            return None
        else:
            return code_string, most_recent_expiration

    def _generate(self, id_pattern='*'):
        cds = self.__cf.load(self.__data_file)
        first_time = True
        keep_going = True
        to_print = True
        while keep_going:
            cds_to_calc = list(filter(lambda x: self._match_clientid(x, id_pattern), cds))
            if len(cds_to_calc) == 0:
                print("No HOTP/TOTP configurations found.")
                return

            if to_print:
                to_print = False
                print()
                for i, el in enumerate(cds_to_calc):
                    print("{}- {}".format(i, el.client_id()))

            print()
            print("Select a number between 0-{} to generate passkey.".format(len(cds_to_calc) - 1))

            target_idx = int(input())
            if type(target_idx) == int and target_idx >= 0 and target_idx <= (len(cds_to_calc) - 1):
                cd_to_calc = cds_to_calc[target_idx]
            else:
                cd_to_calc = None
                keep_going = False
            print()

            if cd_to_calc is None:
                return
            if not first_time:
                print("")
            first_time = False
            code_string, soonest_expiration = self._generate_once(cd_to_calc)
            pyperclip.copy(code_string)

    def _match_clientid(self, cd, pattern='*'):
        if pattern == '*':
            return True
        if pattern != self.__raw_client_id_pattern:
            self.__raw_client_id_pattern = pattern
            if '*' not in pattern:
                expression = self._escape_for_re("*{0}*".format(pattern))
            else:
                expression = self._escape_for_re(pattern)
            self.__re_client_id_pattern = re.compile(expression)
        if self.__re_client_id_pattern.match(cd.client_id()) is not None:
            return True
        return False

    @staticmethod
    def _escape_for_re(clear_text):
        """
            Convert a wildcard string to a regular expression string,
            escaping all the regular expression special characters.
        """
        if clear_text is None:
            return '^.*$'
        wc_text = clear_text.strip()
        if len(wc_text) == 0:
            return '^.*$'

        re_text = ['^']
        for c in wc_text:
            if '*' == c:
                re_text.append('.*')
            elif c in ('.', '^', '$', '+', '?', '\\', '|', '{', '(', '['):
                re_text.append("\\{0}".format(c))
            else:
                re_text.append(c)
        re_text.append('$')
        return "".join(re_text)

    def _show_version(self):
        import tfa_generator
        print("tfa-generator version {0}".format(tfa_generator.__version__))


def main():
    m = CLI(sys.argv[1:])
    m.execute()

if __name__ == "__main__":
    main()