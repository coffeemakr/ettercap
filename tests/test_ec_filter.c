#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>
#include <sys/wait.h>
#include <limits.h>
#include <check.h>

#include <ec.h>
#include <ec_libettercap.h>
#include <ec_filter.h>
#include <ec_version.h>

static inline u_int16 align8(u_int16 value)
{
    return (value + 7) & ~((u_int16)7);
}

static int write_filter_with_header(const char *path, u_int16 data, u_int16 code, const void *code_data, size_t code_len)
{
    int fd = mkstemp((char *)path);
    if (fd == -1)
        return -1;

    struct filter_header fh;
    fh.magic = htons(EC_FILTER_MAGIC);
    memset(fh.version, 0, sizeof(fh.version));
    strncpy(fh.version, EC_VERSION, sizeof(fh.version) - 1);
    fh.data = data;
    fh.code = code;

    if (write(fd, &fh, sizeof(fh)) != sizeof(fh)) {
        close(fd);
        return -1;
    }

    if (lseek(fd, code, SEEK_SET) == -1) {
        close(fd);
        return -1;
    }

    if (code_len && write(fd, code_data, code_len) != (ssize_t)code_len) {
        close(fd);
        return -1;
    }

    close(fd);
    return 0;
}

static int write_valid_filter_file(const char *path)
{
    struct filter_op exit_op = { .opcode = FOP_EXIT };
    u_int16 data_offset = sizeof(struct filter_header);
    u_int16 code_offset = align8(sizeof(struct filter_header));
    return write_filter_with_header(path, data_offset, code_offset, &exit_op, sizeof(exit_op));
}

static int write_malformed_filter(const char *path)
{
    return write_filter_with_header(path, sizeof(struct filter_header), 0x1000, NULL, 0);
}

START_TEST(test_filter_load_rejects_malformed_header)
{
    char tmp[] = "/tmp/ec_filter_test_XXXXXX";
    fail_if(write_malformed_filter(tmp) != 0, "Could not write malformed filter file");

    struct filter_list *list = NULL;
    int ret = filter_load_file(tmp, &list, 1);

    unlink(tmp);

    fail_if(ret == E_SUCCESS, "Malformed filter file should not load successfully");
    fail_if(list != NULL, "filter_load_file should not return a valid list on malformed input");
}
END_TEST

START_TEST(test_filter_load_rejects_bad_code_offset)
{
    char tmp[] = "/tmp/ec_filter_test_XXXXXX";
    struct filter_op exit_op = { .opcode = FOP_EXIT };
    u_int16 code_offset = align8(sizeof(struct filter_header));
    fail_if(write_filter_with_header(tmp, sizeof(struct filter_header), code_offset, &exit_op, sizeof(exit_op)) != 0,
            "Could not write base filter file for bad code offset test");

    /* artificially make the code offset beyond the end of the file */
    int fd = open(tmp, O_RDWR | O_BINARY);
    fail_if(fd == -1, "Could not reopen temporary filter file");
    struct filter_header fh;
    fail_if(read(fd, &fh, sizeof(fh)) != sizeof(fh), "Could not read temporary filter header");
    fh.code = align8(sizeof(struct filter_header) + sizeof(exit_op) + 8);
    lseek(fd, 0, SEEK_SET);
    fail_if(write(fd, &fh, sizeof(fh)) != sizeof(fh), "Could not rewrite temporary filter header");
    close(fd);

    struct filter_list *list = NULL;
    int ret = filter_load_file(tmp, &list, 1);
    unlink(tmp);

    fail_if(ret == E_SUCCESS, "Bad code offset filter should not load successfully");
    fail_if(list != NULL, "filter_load_file should not return a valid list for bad code offset");
}
END_TEST

START_TEST(test_filter_load_rejects_data_after_code)
{
    char tmp[] = "/tmp/ec_filter_test_XXXXXX";
    struct filter_op exit_op = { .opcode = FOP_EXIT };
    u_int16 code_offset = align8(sizeof(struct filter_header));
    /* place data after code and keep a valid code size */
    fail_if(write_filter_with_header(tmp, code_offset + sizeof(exit_op), code_offset, &exit_op, sizeof(exit_op)) != 0,
            "Could not write bad data layout filter file");

    struct filter_list *list = NULL;
    int ret = filter_load_file(tmp, &list, 1);
    unlink(tmp);

    fail_if(ret == E_SUCCESS, "Filter with data after code should not load successfully");
    fail_if(list != NULL, "filter_load_file should not return a valid list when data follows code");
}
END_TEST

START_TEST(test_filter_load_accepts_minimal_valid_filter)
{
    char tmp[] = "/tmp/ec_filter_test_XXXXXX";
    struct filter_op exit_op = { .opcode = FOP_EXIT };
    u_int16 code_offset = align8(sizeof(struct filter_header));
    fail_if(write_filter_with_header(tmp, sizeof(struct filter_header), code_offset, &exit_op, sizeof(exit_op)) != 0,
            "Could not write minimal valid filter file");

    struct filter_list *list = NULL;
    int ret = filter_load_file(tmp, &list, 1);
    unlink(tmp);

    fail_if(ret != E_SUCCESS, "Minimal valid filter should load successfully");
    fail_if(list == NULL, "filter_load_file should return a valid list for a minimal valid filter");
    if (list) {
        filter_unload(&list);
    }
}
END_TEST

START_TEST(test_filter_load_accepts_generated_valid_filter)
{
    char tmp[] = "/tmp/ec_filter_test_XXXXXX";
    fail_if(write_valid_filter_file(tmp) != 0, "Could not write generated valid filter file");

    struct filter_list *list = NULL;
    int ret = filter_load_file(tmp, &list, 1);
    unlink(tmp);

    fail_if(ret != E_SUCCESS, "Generated valid filter should load successfully");
    fail_if(list == NULL, "filter_load_file should return a valid list for generated valid filter");
    if (list) {
        filter_unload(&list);
    }
}
END_TEST

Suite *ts_test_filter(void)
{
    Suite *suite = suite_create("ts_test_filter");
    TCase *tcase = tcase_create("filter_load");
    tcase_add_test(tcase, test_filter_load_rejects_malformed_header);
    tcase_add_test(tcase, test_filter_load_rejects_bad_code_offset);
    tcase_add_test(tcase, test_filter_load_rejects_data_after_code);
    tcase_add_test(tcase, test_filter_load_accepts_minimal_valid_filter);
    tcase_add_test(tcase, test_filter_load_accepts_generated_valid_filter);
    suite_add_tcase(suite, tcase);
    return suite;
}

int main(void)
{
    int number_failed;

    libettercap_init("test", "0.0.1");
    filter_init_mutex();

    Suite *suite = ts_test_filter();
    SRunner *runner = srunner_create(suite);
    srunner_run_all(runner, CK_VERBOSE);
    number_failed = srunner_ntests_failed(runner);
    srunner_free(runner);
    return number_failed;
}
