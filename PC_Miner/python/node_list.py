# Munex node list -- fallback nodes for the PC miner.
#
# The miner connects to the seed node below by default. To mine on
# another node instead, type its IP/host at the miner startup prompt,
# pass --node, or add it to this list. Entries are tried in order,
# first reachable node is used. Bare IPs/hosts, host:port, and full
# ws:// or wss:// URLs all work. Keep this file in the same folder
# as PC_Miner.py.

FALLBACK_NODES = [
    "62.83.173.198",
    "munexseed.duckdns.org",
]
