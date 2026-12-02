/* Copyright © 2026 Arista Networks, Inc. All rights reserved.
 *
 * Use of this source code is governed by the MIT license that can be found
 * in the LICENSE file.
 */

#include <errno.h>
#include <stdbool.h>

#include "net.h"

int __real_net_if_add(int sockfd, const struct nic_options *nicopts);

int __wrap_net_if_add(int sockfd, const struct nic_options *nicopts)
{
	/* create_nics calls each NIC's initial add and possible retry consecutively. */
	static const struct nic_options *last_nic;
	static bool forced_eexist;

	if (nicopts != last_nic) {
		last_nic = nicopts;
		forced_eexist = false;
	}

	if (!forced_eexist) {
		forced_eexist = true;
		errno = EEXIST;
		return -1;
	}

	return __real_net_if_add(sockfd, nicopts);
}
