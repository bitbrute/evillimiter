"""Global constants for evillimiter."""
import shutil

BROADCAST = "ff:ff:ff:ff:ff:ff"
BIN_TC = shutil.which("tc")
BIN_IPTABLES = shutil.which("iptables")
BIN_SYSCTL = shutil.which("sysctl")
IP_FORWARD_LOC = "net.ipv4.ip_forward"
