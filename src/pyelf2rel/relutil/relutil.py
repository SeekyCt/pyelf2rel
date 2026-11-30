from argparse import ArgumentParser
from sys import argv

from pyelf2rel.relutil.dump_sections import DumpSections
from pyelf2rel.relutil.subcommand import SubCommand

subcommands: list[type[SubCommand]] = [DumpSections]


def main(argv: list[str]):
    parser = ArgumentParser(description="Utilities for Nintendo REL files")

    subparsers = parser.add_subparsers(required=True)
    for subcommand in subcommands:
        subparser = subparsers.add_parser(subcommand.get_name())
        subcommand.register(subparser)
        subparser.set_defaults(cls=subcommand)

    args = parser.parse_args(argv)
    args.cls().run(args)


def entry():
    main(argv[1:])
