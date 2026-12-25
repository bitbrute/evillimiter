from .io import IO


_MAIN_BANNER = r"""{}
╔══════════════════════════════════════════════════════════════════════════════╗
║                                                                              ║
║              ░█▄█░█▀█░█░█░█▀█░█▀▄   ░█▀▄░█▀█░▀█▀░█▀█░█▀▄░█▀█                 ║
║              ░█░█░█▀▀░█░█░█░█░█▀▄   ░█▀▄░█▀█░░█░░█░█░█▀▄░█░█                 ║
║              ░▀░▀░▀░░░▀▀▀░▀▀▀░▀░▀   ░▀▀░░▀▀▀░░▀░░▀░▀░▀░▀░▀▀▀                 ║
║                                                                              ║
║                        Network Resource Manager                              ║
║                                                                              ║
║              Advanced bandwidth control and network telemetry                ║
║                   for enterprise environments and labs                       ║
║                                                                              ║
╠══════════════════════════════════════════════════════════════════════════════╣
║                          Network Operations Team                             ║
║                                v[_V_]                                        ║
╚══════════════════════════════════════════════════════════════════════════════╝

""".format(
    IO.Style.RESET_ALL + IO.Style.BRIGHT
)


def get_main_banner(version):
    return _MAIN_BANNER.replace("[_V_]", version)
