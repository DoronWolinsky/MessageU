
#include <iostream>
#include <fstream>
#include <cstdio>
#include <exception>
#include "config.hpp"
#include "utils.hpp"
#include "protocol.hpp"
#include "tcp_client.hpp"
#include "client_flow.hpp"
#include "client_state.hpp"

static int failures = 0;


static void write_file(const char* path, const std::string& content);
int tests();
template <typename Fn>
static void expect_throw(Fn fn, const char* msg);
static void expect(bool cond, const char* msg);
static void test_le_helpers();
static void test_pack_request_header();
static void test_unpack_response_header_ok();