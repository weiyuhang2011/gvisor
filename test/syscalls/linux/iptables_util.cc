// Copyright 2026 The gVisor Authors.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

#include "test/syscalls/linux/iptables_util.h"

// Netfilter headers require <netinet/in.h> to precede them.
// clang-format off
#include <netinet/in.h>
// clang-format on

#include <errno.h>
#include <linux/netfilter.h>
#include <linux/netfilter/x_tables.h>
#include <linux/netfilter_ipv4.h>
#include <linux/netfilter_ipv6.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>

#include <string>
#include <vector>

#include "test/syscalls/linux/iptables.h"
#include "test/util/cleanup.h"
#include "test/util/posix_error.h"

namespace gvisor {
namespace testing {

namespace {

template <typename ReplaceType, typename EntryType>
std::vector<char> MakeUserChainTargetReplacePayloadImpl(int local_in_hook,
                                                        int forward_hook,
                                                        int local_out_hook) {
  const size_t kEmptyErrorEntrySize =
      sizeof(EntryType) + sizeof(struct xt_error_target);
  const size_t kEmptyStandardEntrySize =
      sizeof(EntryType) + sizeof(struct xt_standard_target);

  const size_t num_entries = 4;
  const size_t total_entries_size =
      2 * kEmptyErrorEntrySize + 2 * kEmptyStandardEntrySize;
  const size_t replace_size = sizeof(ReplaceType) + total_entries_size;
  std::vector<char> buf(replace_size, 0);

  ReplaceType* repl = reinterpret_cast<ReplaceType*>(buf.data());
  snprintf(repl->name, sizeof(repl->name), "filter");
  repl->valid_hooks =
      (1 << local_in_hook) | (1 << forward_hook) | (1 << local_out_hook);
  repl->num_entries = num_entries;
  repl->size = total_entries_size;
  repl->num_counters = num_entries;

  // Both LOCAL_IN and LOCAL_OUT hook entries point to Entry 0
  // (UserChainTarget). Their underflows point to Entry 1 (ACCEPT).
  repl->hook_entry[local_in_hook] = 0;
  repl->underflow[local_in_hook] = kEmptyErrorEntrySize;

  repl->hook_entry[local_out_hook] = 0;
  repl->underflow[local_out_hook] = kEmptyErrorEntrySize;

  repl->hook_entry[forward_hook] = kEmptyErrorEntrySize;
  repl->underflow[forward_hook] = kEmptyErrorEntrySize;

  char* dst = buf.data() + sizeof(ReplaceType);
  size_t offset = 0;

  // Entry 0 (LOCAL_IN hook): An XT_ERROR_TARGET with errorname = "my_chain"
  // (which is parsed by gVisor as a UserChainTarget).
  {
    EntryType* e = reinterpret_cast<EntryType*>(dst + offset);
    e->target_offset = sizeof(EntryType);
    e->next_offset = kEmptyErrorEntrySize;
    struct xt_error_target* t =
        reinterpret_cast<struct xt_error_target*>(e->elems);
    t->target.u.user.target_size = sizeof(*t);
    snprintf(t->target.u.user.name, sizeof(t->target.u.user.name), "ERROR");
    snprintf(t->errorname, sizeof(t->errorname), "my_chain");
    offset += e->next_offset;
  }

  // Entry 1 (FORWARD hook): Standard ACCEPT target.
  {
    EntryType* e = reinterpret_cast<EntryType*>(dst + offset);
    e->target_offset = sizeof(EntryType);
    e->next_offset = kEmptyStandardEntrySize;
    struct xt_standard_target* t =
        reinterpret_cast<struct xt_standard_target*>(e->elems);
    t->target.u.user.target_size = sizeof(*t);
    t->verdict = -NF_ACCEPT - 1;
    offset += e->next_offset;
  }

  // Entry 2 (LOCAL_OUT hook): Standard ACCEPT target.
  {
    EntryType* e = reinterpret_cast<EntryType*>(dst + offset);
    e->target_offset = sizeof(EntryType);
    e->next_offset = kEmptyStandardEntrySize;
    struct xt_standard_target* t =
        reinterpret_cast<struct xt_standard_target*>(e->elems);
    t->target.u.user.target_size = sizeof(*t);
    t->verdict = -NF_ACCEPT - 1;
    offset += e->next_offset;
  }

  // Entry 3 (Final error entry): Mandatory table end sentinel ("ERROR").
  {
    EntryType* e = reinterpret_cast<EntryType*>(dst + offset);
    e->target_offset = sizeof(EntryType);
    e->next_offset = kEmptyErrorEntrySize;
    struct xt_error_target* t =
        reinterpret_cast<struct xt_error_target*>(e->elems);
    t->target.u.user.target_size = sizeof(*t);
    snprintf(t->target.u.user.name, sizeof(t->target.u.user.name), "ERROR");
    snprintf(t->errorname, sizeof(t->errorname), "ERROR");
    offset += e->next_offset;
  }

  return buf;
}

// Returns a rule with an empty header, no matches and the given target.
template <typename EntryType>
std::vector<char> MakeUnconditionalRule(const std::vector<char>& target) {
  EntryType header;
  memset(&header, 0, sizeof(header));
  return MakeRule(header, {}, target);
}

template <typename GetEntriesType>
PosixErrorOr<TableEntries> GetTableImpl(int sock, int level,
                                        const std::string& table) {
  TableEntries result;
  memset(&result.info, 0, sizeof(result.info));
  snprintf(result.info.name, sizeof(result.info.name), "%s", table.c_str());
  socklen_t info_size = sizeof(result.info);
  // IP6T_SO_GET_INFO and IP6T_SO_GET_ENTRIES have the same values as the
  // IPv4 options, and IPv6 uses the same struct ipt_getinfo layout.
  if (getsockopt(sock, level, IPT_SO_GET_INFO, &result.info, &info_size) < 0) {
    return PosixError(errno, "getsockopt(IPT_SO_GET_INFO)");
  }

  std::vector<char> buf(sizeof(GetEntriesType) + result.info.size);
  GetEntriesType* get = reinterpret_cast<GetEntriesType*>(buf.data());
  snprintf(get->name, sizeof(get->name), "%s", table.c_str());
  get->size = result.info.size;
  socklen_t entries_size = buf.size();
  if (getsockopt(sock, level, IPT_SO_GET_ENTRIES, get, &entries_size) < 0) {
    return PosixError(errno, "getsockopt(IPT_SO_GET_ENTRIES)");
  }
  const char* entries = reinterpret_cast<const char*>(get->entrytable);
  result.entries.assign(entries, entries + get->size);
  return result;
}

// Writes replace, followed by entries, with IP{,6}T_SO_SET_REPLACE. The kernel
// copies the counters of the table being replaced out to an array of
// num_counters elements, which must be the number of rules in that table.
template <typename ReplaceType>
PosixError SetReplace(int sock, int level, ReplaceType replace,
                      const std::vector<char>& entries,
                      unsigned int num_counters) {
  std::vector<struct xt_counters> counters(num_counters);
  replace.num_counters = num_counters;
  replace.counters = counters.data();

  const char* replace_bytes = reinterpret_cast<const char*>(&replace);
  std::vector<char> buf(replace_bytes, replace_bytes + sizeof(replace));
  buf.insert(buf.end(), entries.begin(), entries.end());
  // IP6T_SO_SET_REPLACE has the same value as IPT_SO_SET_REPLACE.
  if (setsockopt(sock, level, IPT_SO_SET_REPLACE, buf.data(), buf.size()) < 0) {
    return PosixError(errno, "setsockopt(IPT_SO_SET_REPLACE)");
  }
  return NoError();
}

// Writes table, as GetTableImpl returns it, in place of a table that has
// num_counters rules.
template <typename ReplaceType>
PosixError RestoreTable(int sock, int level, const TableEntries& table,
                        unsigned int num_counters) {
  ReplaceType replace;
  memset(&replace, 0, sizeof(replace));
  static_assert(sizeof(replace.hook_entry) == sizeof(table.info.hook_entry));
  static_assert(sizeof(replace.underflow) == sizeof(table.info.underflow));
  snprintf(replace.name, sizeof(replace.name), "%s", table.info.name);
  replace.valid_hooks = table.info.valid_hooks;
  replace.num_entries = table.info.num_entries;
  replace.size = table.info.size;
  memcpy(replace.hook_entry, table.info.hook_entry, sizeof(replace.hook_entry));
  memcpy(replace.underflow, table.info.underflow, sizeof(replace.underflow));
  return SetReplace(sock, level, replace, table.entries, num_counters);
}

template <typename ReplaceType, typename EntryType, typename GetEntriesType>
PosixErrorOr<Cleanup> ReplaceTableWithRuleImpl(int sock, int level,
                                               const std::string& table,
                                               int hook,
                                               const std::vector<char>& rule) {
  ASSIGN_OR_RETURN_ERRNO(TableEntries current,
                         GetTableImpl<GetEntriesType>(sock, level, table));
  if (hook < 0 || hook >= NF_IP_NUMHOOKS ||
      !(current.info.valid_hooks & (1 << hook))) {
    return PosixError(EINVAL, "table " + table + " has no such hook");
  }

  ReplaceType replace;
  memset(&replace, 0, sizeof(replace));
  snprintf(replace.name, sizeof(replace.name), "%s", table.c_str());
  replace.valid_hooks = current.info.valid_hooks;

  std::vector<char> entries;
  for (int h = 0; h < NF_IP_NUMHOOKS; h++) {
    if (!(current.info.valid_hooks & (1 << h))) {
      continue;
    }
    replace.hook_entry[h] = entries.size();
    if (h == hook) {
      entries.insert(entries.end(), rule.begin(), rule.end());
      replace.num_entries++;
    }
    replace.underflow[h] = entries.size();
    std::vector<char> policy =
        MakeUnconditionalRule<EntryType>(MakeAcceptTarget());
    entries.insert(entries.end(), policy.begin(), policy.end());
    replace.num_entries++;
  }
  char error_name[XT_FUNCTION_MAXNAMELEN] = {};
  snprintf(error_name, sizeof(error_name), "%s", XT_ERROR_TARGET);
  std::vector<char> error = MakeUnconditionalRule<EntryType>(
      MakeEntryTarget(XT_ERROR_TARGET, 0, error_name, sizeof(error_name)));
  entries.insert(entries.end(), error.begin(), error.end());
  replace.num_entries++;
  replace.size = entries.size();

  // RETURN_IF_ERRNO evaluates its argument more than once.
  PosixError replaced =
      SetReplace(sock, level, replace, entries, current.info.num_entries);
  RETURN_IF_ERRNO(replaced);
  return Cleanup([sock, level, current, num_entries = replace.num_entries] {
    EXPECT_NO_ERRNO(
        RestoreTable<ReplaceType>(sock, level, current, num_entries));
  });
}

}  // namespace

std::vector<char> MakeUserChainTargetReplacePayload4() {
  return MakeUserChainTargetReplacePayloadImpl<struct ipt_replace,
                                               struct ipt_entry>(
      NF_IP_LOCAL_IN, NF_IP_FORWARD, NF_IP_LOCAL_OUT);
}

std::vector<char> MakeUserChainTargetReplacePayload6() {
  return MakeUserChainTargetReplacePayloadImpl<struct ip6t_replace,
                                               struct ip6t_entry>(
      NF_IP6_LOCAL_IN, NF_IP6_FORWARD, NF_IP6_LOCAL_OUT);
}

std::vector<char> MakeEntryMatch(const std::string& name, uint8_t revision,
                                 const void* data, size_t size) {
  std::vector<char> buf(XT_ALIGN(sizeof(struct xt_entry_match) + size));
  struct xt_entry_match* match =
      reinterpret_cast<struct xt_entry_match*>(buf.data());
  match->u.user.match_size = buf.size();
  snprintf(match->u.user.name, sizeof(match->u.user.name), "%s", name.c_str());
  match->u.user.revision = revision;
  if (size > 0) {
    memcpy(match->data, data, size);
  }
  return buf;
}

std::vector<char> MakeEntryTarget(const std::string& name, uint8_t revision,
                                  const void* data, size_t size) {
  std::vector<char> buf(XT_ALIGN(sizeof(struct xt_entry_target) + size));
  struct xt_entry_target* target =
      reinterpret_cast<struct xt_entry_target*>(buf.data());
  target->u.user.target_size = buf.size();
  snprintf(target->u.user.name, sizeof(target->u.user.name), "%s",
           name.c_str());
  target->u.user.revision = revision;
  if (size > 0) {
    memcpy(target->data, data, size);
  }
  return buf;
}

std::vector<char> MakeAcceptTarget() {
  // The standard target has an empty name. Its verdict is the negated
  // netfilter verdict minus one.
  int verdict = -NF_ACCEPT - 1;
  return MakeEntryTarget("", 0, &verdict, sizeof(verdict));
}

PosixErrorOr<bool> HaveMatchRevision(int sock, bool ipv6,
                                     const std::string& name,
                                     uint8_t revision) {
  struct xt_get_revision rev = {};
  snprintf(rev.name, sizeof(rev.name), "%s", name.c_str());
  rev.revision = revision;
  socklen_t rev_len = sizeof(rev);
  int ret = ipv6 ? getsockopt(sock, SOL_IPV6, IP6T_SO_GET_REVISION_MATCH, &rev,
                              &rev_len)
                 : getsockopt(sock, SOL_IP, IPT_SO_GET_REVISION_MATCH, &rev,
                              &rev_len);
  if (ret == 0) {
    return true;
  }
  if (errno == ENOENT || errno == EPROTONOSUPPORT) {
    return false;
  }
  return PosixError(errno, "IPT_SO_GET_REVISION_MATCH");
}

PosixErrorOr<TableEntries> GetTable(int sock, bool ipv6,
                                    const std::string& table) {
  if (ipv6) {
    return GetTableImpl<struct ip6t_get_entries>(sock, SOL_IPV6, table);
  }
  return GetTableImpl<struct ipt_get_entries>(sock, SOL_IP, table);
}

PosixErrorOr<Cleanup> ReplaceTableWithRule(int sock, bool ipv6,
                                           const std::string& table, int hook,
                                           const std::vector<char>& rule) {
  if (ipv6) {
    return ReplaceTableWithRuleImpl<struct ip6t_replace, struct ip6t_entry,
                                    struct ip6t_get_entries>(sock, SOL_IPV6,
                                                             table, hook, rule);
  }
  return ReplaceTableWithRuleImpl<struct ipt_replace, struct ipt_entry,
                                  struct ipt_get_entries>(sock, SOL_IP, table,
                                                          hook, rule);
}

}  // namespace testing
}  // namespace gvisor
