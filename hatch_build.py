import os
import sys

from hatchling.builders.hooks.plugin.interface import BuildHookInterface


def create_mo_files():
    from babel.messages.frontend import CompileCatalog

    cmd = CompileCatalog()
    cmd.directory = os.path.join(
        os.path.dirname(__file__), "src", "auth_client_playground", "translations"
    )
    cmd.statistics = True
    cmd.finalize_options()
    return cmd.run()


class CustomBuildHook(BuildHookInterface):
    def initialize(self, version, build_data):
        create_mo_files()


if __name__ == "__main__":
    exit_code = create_mo_files()
    sys.exit(exit_code)
