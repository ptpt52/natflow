/* Isolated test only. Never built or installed by the production Makefile. */
#include <linux/module.h>
#include <linux/string.h>
#include "natflow_dpi_lib.h"

static unsigned int fault;
module_param(fault, uint, 0);

static struct natflow_dpi_app_meta apps[] = {
	{ 1, 1, 1, "DNS" },
	{ 70000, 21, 0, "RELOAD_TEST" },
};

static u32 fixture_host(const unsigned char *host, unsigned int len)
{
	static const char test[] = "reload.example";

	return len == sizeof(test) - 1 && !memcmp(host, test, len) ? 70000 : 0;
}

static void fixture_packet(const struct natflow_dpi_packet *packet,
                           struct natflow_dpi_result *result)
{
	result->state = packet->state ? packet->state : 1;
}

static unsigned int fixture_pull(u8 proto, unsigned int len)
{
	return 0;
}

static struct natflow_dpi_ops fixture = {
	.abi_version = NATFLOW_DPI_LIB_ABI,
	.state_version = NATFLOW_DPI_STATE_VERSION,
	.library_version = 77,
	.catalog_revision = 99,
	.app_count = ARRAY_SIZE(apps),
	.apps = apps,
	.match_host = fixture_host,
	.match_packet = fixture_packet,
	.pull_len = fixture_pull,
};

static int __init fixture_init(void)
{
	switch (fault) {
	case 1:
		fixture.abi_version++;
		break;
	case 2:
		fixture.state_version++;
		break;
	case 3:
		apps[0].category_id++;
		break;
	case 4:
		apps[0].name[0] = 'X';
		break;
	case 5:
		apps[1].app_id = 1;
		break;
	default:
		break;
	}
	return natflow_dpi_register(&fixture);
}

static void __exit fixture_exit(void)
{
	natflow_dpi_unregister(&fixture);
}

module_init(fixture_init);
module_exit(fixture_exit);
MODULE_DESCRIPTION("Natflow DPI isolated reload test");
MODULE_LICENSE("GPL");
