"""RASTT - Colors & display utilities"""

class C:
    RED     = '\033[91m'
    GREEN   = '\033[92m'
    YELLOW  = '\033[93m'
    BLUE    = '\033[94m'
    MAGENTA = '\033[95m'
    CYAN    = '\033[96m'
    WHITE   = '\033[97m'
    BOLD    = '\033[1m'
    DIM     = '\033[2m'
    RESET   = '\033[0m'

def banner():
    print(f"""{C.CYAN}{C.BOLD}
██████╗  █████╗ ███████╗████████╗████████╗
██╔══██╗██╔══██╗██╔════╝╚══██╔══╝╚══██╔══╝
██████╔╝███████║███████╗   ██║      ██║   
██╔══██╗██╔══██║╚════██║   ██║      ██║   
██║  ██║██║  ██║███████║   ██║      ██║   
╚═╝  ╚═╝╚═╝  ╚═╝╚══════╝   ╚═╝      ╚═╝   
{C.RESET}{C.YELLOW}  Recon And Security Testing Tool  v1.0{C.RESET}
{C.DIM}  Bug Bounty Assistant | Authorized Use Only{C.RESET}
{C.RED}  ⚠  Only test targets you have explicit written authorization for{C.RESET}
""")

def section(title):
    print(f"\n{C.CYAN}{C.BOLD}{'─'*52}{C.RESET}")
    print(f"{C.CYAN}{C.BOLD}  {title}{C.RESET}")
    print(f"{C.CYAN}{C.BOLD}{'─'*52}{C.RESET}")

def success(msg): print(f"{C.GREEN}  [+]{C.RESET} {msg}")
def info(msg):    print(f"{C.BLUE}  [*]{C.RESET} {msg}")
def warn(msg):    print(f"{C.YELLOW}  [!]{C.RESET} {msg}")
def error(msg):   print(f"{C.RED}  [-]{C.RESET} {msg}")
def cmd(msg):     print(f"{C.DIM}      $ {msg}{C.RESET}")
def prompt(msg):  return input(f"{C.MAGENTA}  [?]{C.RESET} {msg} ")
