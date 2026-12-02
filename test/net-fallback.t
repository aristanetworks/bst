#!/usr/bin/env cram.sh

EEXIST fallback keeps the requested NIC identity

The noninstalled helper has no capabilities, so this regression requires root.

	$ test "$(id -u)" -eq 0 || exit 80

	$ bst-net-test --nic bst0,type=dummy,address=02:00:00:00:00:10 bst-net-test --nic veth1,type=veth,address=02:00:00:00:00:11 --nic bst1,type=dummy,address=02:00:00:00:00:12 --nic abcdefghijklmno,type=dummy,address=02:00:00:00:00:13 --ip 192.0.2.1/24,dev=veth1 --route dst=198.51.100.0/24,gateway=192.0.2.2,dev=veth1 -- sh -ec '
	> links=$(ip -j -d link show)
	> printf "%s\n" "$links" | jq -e --arg mac 02:00:00:00:00:11 "any(.[]; .ifname == \"veth1\" and .linkinfo.info_kind == \"veth\" and .address == \$mac and (.flags | index(\"UP\") != null))"
	> printf "%s\n" "$links" | jq -e "([.[] | select(.ifname != \"veth1\" and .linkinfo.info_kind == \"veth\")] | length) == 1"
	> printf "%s\n" "$links" | jq -e --arg mac 02:00:00:00:00:12 "any(.[]; .ifname == \"bst1\" and .linkinfo.info_kind == \"dummy\" and .address == \$mac and (.flags | index(\"UP\") != null))"
	> printf "%s\n" "$links" | jq -e --arg mac 02:00:00:00:00:13 "any(.[]; .ifname == \"abcdefghijklmno\" and .linkinfo.info_kind == \"dummy\" and .address == \$mac and (.flags | index(\"UP\") != null))"
	> ip -j addr show veth1 | jq -e "any(.[0].addr_info[]; .family == \"inet\" and .local == \"192.0.2.1\" and .prefixlen == 24)"
	> ip -j route show 198.51.100.0/24 | jq -e "any(.[]; .dst == \"198.51.100.0/24\" and .gateway == \"192.0.2.2\" and .dev == \"veth1\")"
	> '
	true
	true
	true
	true
	true
	true

Duplicate requested names still fail at rename

	$ bst-net-test --nic duplicate,type=dummy --nic duplicate,type=dummy -- false 2>&1 | sed -E 's/if_rename bst[0-9]+/if_rename temp/'
	bst-net-test: if_rename temp -> duplicate: File exists
