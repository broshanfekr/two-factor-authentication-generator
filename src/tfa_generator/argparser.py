import argparse
import textwrap


def authenticator_argparser():
    epilog_width = 78

    parser = argparse.ArgumentParser(
        description="Run or manage HOTP/TOTP calculations",
        prog='authenticator'
    )
    parser.add_argument(
        '--version', dest='showVersion', action='store_true',
        default=False, help="show the software version"
    )
    subparsers = parser.add_subparsers(
        title="Sub-commands", description="\nValid Sub-Commands",
        help="\nSub-command Help"
    )

    sp_add = subparsers.add_parser(
        'add',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        help="add a HOTP/TOTP configuration",
        description=textwrap.fill(
            "Add a new HOTP/TOTP configuration",
            width=epilog_width
        )
    )
    sp_add.add_argument(
        'clientIdToAdd', action='store',
        help="a unique identifier for the HOTP/TOTP configuration"
    )
    sp_add.add_argument(
        '--length', type=int, dest='passwordLength', action='store',
        help="length of the generated password (default: 6)"
    )
    sp_add.add_argument(
        '--period', type=int, dest='period', action='store',
        help="length of the time period in seconds for a time-based HOTP calculation (default: 30)"
    )
    sp_add.set_defaults(subcmd='add')

    sp_gen = subparsers.add_parser(
        'generate', aliases=['gen'],
        formatter_class=argparse.RawDescriptionHelpFormatter,
        help="generate passwords for one or more HOTP/TOTP configurations",
        description=textwrap.fill(
            "Generate passwords for one or more HOTP/TOTP",
            width=epilog_width)
    )
    sp_gen.add_argument(
        'clientIdPattern', action='store', nargs='?', default='',
        help="wildcard pattern to match the client IDs of one or " +
             "more HOTP/TOTP configurations"
    )
    sp_gen.add_argument(
        '-e', '--regex', dest='patternIsRegex', action='store_true',
        default=False, help="client_id_pattern is a regular expression"
    )
    sp_gen.add_argument(
        '--refresh', dest='refresh', action='store', default='5',
        help="specify when the time-based passwords are recalcuated." +
             " Can be a period in seconds, or 'expiration' to recalculate" +
             " when any of the periods expire, or 'once' to do it once." +
             " (default: 5 seconds; always 'once' for counter-based" +
             " configurations)"
    )
    sp_gen.set_defaults(subcmd='generate')

    return parser
