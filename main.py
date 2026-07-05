import sys

from tfa_generator import CLI


def main():
    sys.argv = ["cli.py", "generate"]

    m = CLI(sys.argv[1:])
    m.execute()
    print("The end")


if __name__ == "__main__":
    main()
