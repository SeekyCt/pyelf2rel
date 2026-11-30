from abc import ABC, abstractmethod
from argparse import ArgumentParser, Namespace


class SubCommand(ABC):
    @classmethod
    @abstractmethod
    def get_name(cls) -> str: ...

    @classmethod
    @abstractmethod
    def register(cls, parser: ArgumentParser): ...

    @abstractmethod
    def run(self, args: Namespace): ...
