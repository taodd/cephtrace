#include <cassert>
#include <cstring>
#include <iostream>
#include <linux/types.h>
#include <string>
#include <vector>

#include "bpf_ceph_types.h"
#include "utils.h"

int main() {
    std::cout << "Running unit tests for parse_osd_id_from_tokens..." << std::endl;

    // Test 1: Standard --id 0 (separate tokens)
    {
        std::vector<std::string> args = {"ceph-osd", "--id", "0", "-f"};
        int id = parse_osd_id_from_tokens(args);
        assert(id == 0);
        std::cout << "  [PASS] Test 1: --id 0 -> 0" << std::endl;
    }

    // Test 2: Assignment --id=5
    {
        std::vector<std::string> args = {"ceph-osd", "--id=5", "-f"};
        int id = parse_osd_id_from_tokens(args);
        assert(id == 5);
        std::cout << "  [PASS] Test 2: --id=5 -> 5" << std::endl;
    }

    // Test 3: Standard -i 12 (separate tokens)
    {
        std::vector<std::string> args = {"ceph-osd", "-i", "12", "-f"};
        int id = parse_osd_id_from_tokens(args);
        assert(id == 12);
        std::cout << "  [PASS] Test 3: -i 12 -> 12" << std::endl;
    }

    // Test 4: Combined -i3 (no space)
    {
        std::vector<std::string> args = {"ceph-osd", "-i3", "-f"};
        int id = parse_osd_id_from_tokens(args);
        assert(id == 3);
        std::cout << "  [PASS] Test 4: -i3 -> 3" << std::endl;
    }

    // Test 5: Cephadm style -n osd.42
    {
        std::vector<std::string> args = {"ceph-osd", "-n", "osd.42", "-f"};
        int id = parse_osd_id_from_tokens(args);
        assert(id == 42);
        std::cout << "  [PASS] Test 5: -n osd.42 -> 42" << std::endl;
    }

    // Test 6: Cephadm style --name osd.7
    {
        std::vector<std::string> args = {"ceph-osd", "--name", "osd.7", "-f"};
        int id = parse_osd_id_from_tokens(args);
        assert(id == 7);
        std::cout << "  [PASS] Test 6: --name osd.7 -> 7" << std::endl;
    }

    // Test 7: Assignment --name=osd.99
    {
        std::vector<std::string> args = {"ceph-osd", "--name=osd.99", "-f"};
        int id = parse_osd_id_from_tokens(args);
        assert(id == 99);
        std::cout << "  [PASS] Test 7: --name=osd.99 -> 99" << std::endl;
    }

    // Test 8: Long command line (>200 bytes) - tests fix for 199-byte truncation bug
    {
        std::vector<std::string> args = {"ceph-osd"};
        for (int i = 0; i < 50; ++i) {
            args.push_back("--gconf-ceph-some-extremely-long-config-flag-that-takes-up-bytes=" + std::to_string(i));
        }
        args.push_back("--id");
        args.push_back("77");
        int id = parse_osd_id_from_tokens(args);
        assert(id == 77);
        std::cout << "  [PASS] Test 8: Long cmdline (>200 bytes) -> 77" << std::endl;
    }

    // Test 9: No OSD ID specified
    {
        std::vector<std::string> args = {"ceph-osd", "--cluster", "ceph", "-f"};
        int id = parse_osd_id_from_tokens(args);
        assert(id == -1);
        std::cout << "  [PASS] Test 9: No OSD ID -> -1" << std::endl;
    }

    // Test 10: Non-numeric OSD ID (exception safety)
    {
        std::vector<std::string> args = {"ceph-osd", "--id", "invalid_id"};
        int id = parse_osd_id_from_tokens(args);
        assert(id == -1);
        std::cout << "  [PASS] Test 10: Non-numeric ID -> -1" << std::endl;
    }

    std::cout << "Running unit tests for calc_osd_lru_map_entries..." << std::endl;
    {
        assert(calc_osd_lru_map_entries(-1) == 8192);
        assert(calc_osd_lru_map_entries(0) == 8192);
        assert(calc_osd_lru_map_entries(16) == 8192);
        assert(calc_osd_lru_map_entries(32) == 8192);
        assert(calc_osd_lru_map_entries(64) == 16384);
        assert(calc_osd_lru_map_entries(128) == 32768);
        assert(calc_osd_lru_map_entries(256) == 65536);
        assert(calc_osd_lru_map_entries(2048) == 262144);
        std::cout << "  [PASS] Test 11: LRU map entry scaling across CPU counts" << std::endl;
    }

    std::cout << "Running unit tests for ceph_osd_op definitions..." << std::endl;
    {
        assert(ceph_osd_op_extent(CEPH_OSD_OP_READ));
        assert(ceph_osd_op_extent(CEPH_OSD_OP_WRITE));
        assert(ceph_osd_op_extent(CEPH_OSD_OP_TRUNCATE));
        assert(ceph_osd_op_extent(CEPH_OSD_OP_MASKTRUNC));
        assert(ceph_osd_op_extent(CEPH_OSD_OP_TRIMTRUNC));
        assert(!ceph_osd_op_extent(CEPH_OSD_OP_OMAPSETVALS));
        assert(!ceph_osd_op_extent(CEPH_OSD_OP_OMAPGETKEYS));
        assert(!ceph_osd_op_extent(CEPH_OSD_OP_STAT));
        assert(!ceph_osd_op_extent(CEPH_OSD_OP_CALL));

        auto op_name = [](int opc) -> const char * {
            const char *s = "???";
#define TEST_CASE(op, opcode, str) case CEPH_OSD_OP_##op: s = str; break;
            switch (opc) {
            __CEPH_FORALL_OSD_OPS(TEST_CASE)
            }
#undef TEST_CASE
            return s;
        };
        assert(std::strcmp(op_name(CEPH_OSD_OP_GET_INTERNAL_VERSIONS), "get-internal-versions") == 0);
        assert(std::strcmp(op_name(CEPH_OSD_OP_GET_INTERNAL_VERSIONS_V2), "get-internal-versions-v2") == 0);
        assert(std::strcmp(op_name(CEPH_OSD_OP_PG_POOL_MIGRATION_RESERVE), "pg-pool-migration-reserve") == 0);
        assert(std::strcmp(op_name(CEPH_OSD_OP_PG_POOL_MIGRATION_RELEASE), "pg-pool-migration-release") == 0);
        assert(std::strcmp(op_name(0xffff), "???") == 0);
        std::cout << "  [PASS] Test 12: OSD opcodes and ceph_osd_op_extent" << std::endl;
    }

    std::cout << "ALL 12 UNIT TESTS PASSED SUCCESSFULLY!" << std::endl;
    return 0;
}
