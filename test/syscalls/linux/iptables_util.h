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

#ifndef GVISOR_TEST_SYSCALLS_LINUX_IPTABLES_UTIL_H_
#define GVISOR_TEST_SYSCALLS_LINUX_IPTABLES_UTIL_H_

#include <stddef.h>
#include <stdint.h>

#include <string>
#include <vector>

#include "test/syscalls/linux/iptables.h"
#include "test/util/cleanup.h"
#include "test/util/posix_error.h"

namespace gvisor {
namespace testing {

// Creates an iptables (IPv4) replace payload for the "filter" table where a
// built-in hook entry point (LOCAL_IN) points directly to a user-defined chain
// header (an XT_ERROR_TARGET whose errorname is "my_chain"), which gVisor
// unmarshals as a UserChainTarget.
std::vector<char> MakeUserChainTargetReplacePayload4();

// Creates an ip6tables (IPv6) replace payload for the "filter" table where a
// built-in hook entry point (LOCAL_IN) points directly to a user-defined chain
// header (an XT_ERROR_TARGET whose errorname is "my_chain"), which gVisor
// unmarshals as a UserChainTarget.
std::vector<char> MakeUserChainTargetReplacePayload6();

// Returns a struct xt_entry_match with the given name and revision, followed
// by size bytes of match data at data, padded to XT_ALIGN.
std::vector<char> MakeEntryMatch(const std::string& name, uint8_t revision,
                                 const void* data, size_t size);

// Returns a struct xt_entry_target with the given name and revision, followed
// by size bytes of target data at data, padded to XT_ALIGN.
std::vector<char> MakeEntryTarget(const std::string& name, uint8_t revision,
                                  const void* data, size_t size);

// Returns a standard target with the ACCEPT verdict.
std::vector<char> MakeAcceptTarget();

// Returns a rule made of header, then matches, then target. The function sets
// target_offset and next_offset in the returned copy of header. EntryType is
// struct ipt_entry or struct ip6t_entry.
template <typename EntryType>
std::vector<char> MakeRule(const EntryType& header,
                           const std::vector<std::vector<char>>& matches,
                           const std::vector<char>& target) {
  EntryType entry = header;
  size_t matches_size = 0;
  for (const auto& match : matches) {
    matches_size += match.size();
  }
  entry.target_offset = sizeof(EntryType) + matches_size;
  entry.next_offset = entry.target_offset + target.size();

  const char* entry_bytes = reinterpret_cast<const char*>(&entry);
  std::vector<char> rule(entry_bytes, entry_bytes + sizeof(entry));
  for (const auto& match : matches) {
    rule.insert(rule.end(), match.begin(), match.end());
  }
  rule.insert(rule.end(), target.begin(), target.end());
  return rule;
}

// TableEntries holds a table as returned by IP{,6}T_SO_GET_INFO and
// IP{,6}T_SO_GET_ENTRIES.
struct TableEntries {
  struct ipt_getinfo info;

  // The rules of the table, from the first rule to the final error rule.
  std::vector<char> entries;

  // Returns the first rule of the built-in chain for hook.
  const char* HookEntry(int hook) const {
    return entries.data() + info.hook_entry[hook];
  }
};

// Returns whether the kernel has the given revision of the match called name,
// queried through sock (see GetTable). It returns false for ENOENT and
// EPROTONOSUPPORT, and an error for any other failure. On Linux, the query
// also loads the module that holds the match.
PosixErrorOr<bool> HaveMatchRevision(int sock, bool ipv6,
                                     const std::string& name, uint8_t revision);

// Reads the table with the given name through sock, an AF_INET socket if ipv6
// is false or an AF_INET6 socket if ipv6 is true.
PosixErrorOr<TableEntries> GetTable(int sock, bool ipv6,
                                    const std::string& table);

// Replaces the table with the given name through sock (see GetTable). In the
// new table, every built-in chain has only an ACCEPT policy, except that the
// chain for hook starts with rule. rule is a struct ipt_entry if ipv6 is false
// or a struct ip6t_entry if ipv6 is true, with its matches and target, as
// MakeRule returns it.
//
// The returned Cleanup writes the previous table back through sock, so sock
// must stay open until the Cleanup is destroyed. Test cases in a binary can
// share a network namespace, and a rule left in a table would apply to the
// test cases that follow.
PosixErrorOr<Cleanup> ReplaceTableWithRule(int sock, bool ipv6,
                                           const std::string& table, int hook,
                                           const std::vector<char>& rule);

}  // namespace testing
}  // namespace gvisor

#endif  // GVISOR_TEST_SYSCALLS_LINUX_IPTABLES_UTIL_H_
