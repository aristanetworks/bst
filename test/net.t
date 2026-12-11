#!/usr/bin/env cram.sh

Dummy interface

	$ bst --nic dummy,type=dummy,address=fe:ed:de:ad:be:ef -- ip -j -d link show dummy | jq -r '.[0] | "\(.ifname) \(.linkinfo.info_kind) flags=\(.flags | sort | join(",")) mtu=\(.mtu) qdisc=\(.qdisc) state=\(.operstate) mode=\(.linkmode) group=\(.group) qlen=\(.txqlen) mac=\(.address) brd=\(.broadcast)"'
	dummy dummy flags=BROADCAST,LOWER_UP,UP mtu=1500 qdisc=noqueue state=UNKNOWN mode=DEFAULT group=default qlen=1000 mac=fe:ed:de:ad:be:ef brd=ff:ff:ff:ff:ff:ff

Interface names already used in the parent network namespace

	$ bst --nic veth1,type=dummy --nic dummy1,type=dummy --nic abcdefghijklmno,type=dummy -- bst --nic veth1,type=veth,address=02:00:00:00:00:11 --nic dummy1,type=dummy,address=02:00:00:00:00:12 --nic abcdefghijklmno,type=dummy,address=02:00:00:00:00:13 --ip 192.0.2.1/24,dev=veth1 --route dst=198.51.100.0/24,gateway=192.0.2.2,dev=veth1 -- sh -ec '
	> links=$(ip -j -d link show)
	> printf "%s\n" "$links" | jq -e --arg mac 02:00:00:00:00:11 "any(.[]; .ifname == \"veth1\" and .linkinfo.info_kind == \"veth\" and .address == \$mac and (.flags | index(\"UP\") != null))"
	> printf "%s\n" "$links" | jq -e --arg mac 02:00:00:00:00:12 "any(.[]; .ifname == \"dummy1\" and .linkinfo.info_kind == \"dummy\" and .address == \$mac and (.flags | index(\"UP\") != null))"
	> printf "%s\n" "$links" | jq -e --arg mac 02:00:00:00:00:13 "any(.[]; .ifname == \"abcdefghijklmno\" and .linkinfo.info_kind == \"dummy\" and .address == \$mac and (.flags | index(\"UP\") != null))"
	> ip -j addr show veth1 | jq -e "any(.[0].addr_info[]; .family == \"inet\" and .local == \"192.0.2.1\" and .prefixlen == 24)"
	> ip -j route show 198.51.100.0/24 | jq -e "any(.[]; .dst == \"198.51.100.0/24\" and .gateway == \"192.0.2.2\" and .dev == \"veth1\")"
	> '
	true
	true
	true
	true
	true

MACVLANs

	$ bst --nic invalid,type=macvlan,link=invalid,address=fe:ed:de:ad:be:ef -- false
	bst: if_nametoindex invalid: No such device
	[1]

	$ bst --nic parent,dummy bst --nic macvlan0,type=macvlan,link=parent,mode=bridge,address=fe:ed:de:ad:be:ef -- ip -j -d link show macvlan0 | jq -r '.[0] | "\(.ifname) \(.linkinfo.info_kind) flags=\(.flags | sort | join(",")) mac=\(.address) parent=\(.link_index > 0 and .link_netnsid == 0)"'
	macvlan0 macvlan flags=BROADCAST,LOWER_UP,UP mac=fe:ed:de:ad:be:ef parent=true

IPVLANs

	$ bst --nic parent,dummy,address=fe:ed:de:ad:be:ef bst --nic ipvlan,type=ipvlan,link=parent -- ip -j -d link show ipvlan | jq -r '.[0] | "\(.ifname) \(.linkinfo.info_kind) flags=\(.flags | sort | join(",")) mac=\(.address) parent=\(.link_index > 0 and .link_netnsid == 0)"'
	ipvlan ipvlan flags=BROADCAST,LOWER_UP,UP mac=fe:ed:de:ad:be:ef parent=true

Adding addresses

	$ bst --nic dummy,type=dummy,address=fe:ed:de:ad:be:ef --ip 172.20.0.1,dev=dummy -- ip -j addr show dummy | jq '.[0]  | "\(.ifname) \(.address) \(.addr_info[0].local) \(.addr_info[0].prefixlen) \(.addr_info[1].local) \(.addr_info[1].prefixlen)"'
	"dummy fe:ed:de:ad:be:ef 172.20.0.1 32 fe80::fced:deff:fead:beef 64"

	$ bst --nic dummy,type=dummy,address=fe:ed:de:ad:be:ef --ip 172.20.0.1/16,dev=dummy -- ip -j addr show dummy | jq '.[0]  | "\(.ifname) \(.address) \(.addr_info[0].local) \(.addr_info[0].prefixlen) \(.addr_info[1].local) \(.addr_info[1].prefixlen)"'
	"dummy fe:ed:de:ad:be:ef 172.20.0.1 16 fe80::fced:deff:fead:beef 64"

Adding routes

	$ (bst --route gateway=1.1.1.1 -- ip route show 2>&1 || echo [$?]) | sed 's/Network unreachable/Network is unreachable/'
	bst: route_add 0.0.0.0/0 via 1.1.1.1/32 src 0.0.0.0/0 dev  metric 0: Network is unreachable
	[1]

	$ bst --ip 172.20.0.2/16,lo --route src=172.20.0.2,dst=10.0.0.0/8,gateway=172.20.0.1 -- ip route show
	10.0.0.0/8 via 172.20.0.1 dev lo 

	$ bst --ip 172.20.0.2/16,lo --route src=172.20.0.2,gateway=172.20.0.1 -- ip route show
	default via 172.20.0.1 dev lo 

	$ bst --ip 172.20.0.2/16,lo --route dst=10.0.0.0/8,gateway=172.20.0.1 -- ip route show
	10.0.0.0/8 via 172.20.0.1 dev lo 

	$ bst --ip 172.20.0.2/16,lo --route gateway=172.20.0.1 -- ip route show
	default via 172.20.0.1 dev lo 

	$ exp=$(bst --no-loopback-setup sh -c 'ip link set lo up && ip route add default dev lo scope link && ip route show' 2>&1)
	> act=$(bst --route dev=lo,scope=link -- ip route show 2>&1)
	> [ "$exp" = "$act" ] || echo -e "-$exp\n+$act"
