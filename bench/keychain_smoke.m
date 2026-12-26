/*
 * Optional manual-only macOS Data Protection Keychain smoke test helper (#103).
 *
 * Must be compiled together with crates/guanxid/src/storage/trust/macos_keychain_shim.m,
 * embedded inside a user-signed test .app bundle with a test-only keychain-access-groups
 * entitlement (per Apple TN3137), and executed manually inside a macOS user session.
 *
 * Guarantees:
 * - No production namespace, no fallback to legacy file-based keychain, no CLI/env inputs.
 * - Uses fresh random service/account labels outside production and 32 random bytes from
 *   SecRandomCopyBytes kept strictly in memory.
 * - Reads exclusively through the real guanxid_macos_copy_trust_hmac_key shim.
 * - Sets kSecAttrSynchronizable = kCFBooleanFalse and LAContext.interactionNotAllowed = YES.
 * - Deletes only the exact created item by its returned kSecValuePersistentRef on all paths
 *   after SecItemAdd succeeds (no mass deletion by service/account).
 * - Prints status/code tokens only (never secrets, attributes, names, or paths).
 *
 * Exit codes:
 *   0 = PASS (all checks and persistent-ref cleanup succeeded)
 *   1 = FAIL (unexpected status, mismatch, buffer not zeroed, or cleanup failure)
 *   2 = FAIL (missing keychain-access-groups entitlement, -34018)
 *   3 = FAIL (unsupported macOS version < 10.15)
 *   4 = FAIL (CSPRNG or non-interactive LAContext setup failure)
 */

#if !defined(__STDC_WANT_LIB_EXT1__)
#define __STDC_WANT_LIB_EXT1__ 1
#endif

#import <TargetConditionals.h>

#if !defined(__APPLE__) || !TARGET_OS_OSX
#error "bench/keychain_smoke.m must only be compiled for macOS"
#endif

#import <CoreFoundation/CoreFoundation.h>
#import <Foundation/Foundation.h>
#import <LocalAuthentication/LocalAuthentication.h>
#import <Security/Security.h>

#include <inttypes.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

enum {
    GUANXID_KEYCHAIN_OK = 0,
    GUANXID_KEYCHAIN_INVALID_INPUT = 1,
    GUANXID_KEYCHAIN_NOT_FOUND = 2,
    GUANXID_KEYCHAIN_AMBIGUOUS = 3,
    GUANXID_KEYCHAIN_INVALID_LENGTH = 4,
    GUANXID_KEYCHAIN_INTERACTION_NOT_ALLOWED = 5,
    GUANXID_KEYCHAIN_MISSING_ENTITLEMENT = 6,
    GUANXID_KEYCHAIN_UNSUPPORTED_OS = 7,
    GUANXID_KEYCHAIN_CONTEXT_FLAG_FAILED = 8,
    GUANXID_KEYCHAIN_ERROR = 9,
};

enum {
    kSmokeExitPass = 0,
    kSmokeExitFail = 1,
    kSmokeExitMissingEntitlement = 2,
    kSmokeExitUnsupportedOs = 3,
    kSmokeExitSetupError = 4,
};

enum { kSmokeKeyLen = 32, kSmokeRandIdBytes = 16, kSmokeLabelCap = 128 };
static const OSStatus kSmokeErrSecMissingEntitlement = -34018;
static const char kProdNamespacePrefix[] = "guanxi.domain_trust_bindings";
static const char kServicePrefix[] = "dev.guanxi.dpkc.smoke.svc.";
static const char kAccountAPrefix[] = "dev.guanxi.dpkc.smoke.acct-a.";
static const char kAccountBPrefix[] = "dev.guanxi.dpkc.smoke.acct-b.";

extern int32_t guanxid_macos_copy_trust_hmac_key(
    const uint8_t *service,
    size_t service_len,
    const uint8_t *account,
    size_t account_len,
    uint8_t out_key[32]);

static void clear_bytes(void *ptr, size_t len) {
    if (ptr != NULL && len > 0) {
        (void)memset_s(ptr, len, 0, len);
    }
}

static int is_all_zero(const uint8_t *buf, size_t len) {
    uint8_t acc = 0;
    for (size_t i = 0; i < len; i++) {
        acc |= buf[i];
    }
    return acc == 0;
}

static int bytes_equal_ct(const uint8_t *a, const uint8_t *b, size_t len) {
    volatile uint8_t diff = 0;
    for (size_t i = 0; i < len; i++) {
        diff = (uint8_t)(diff | (uint8_t)(a[i] ^ b[i]));
    }
    return diff == 0;
}

static int format_random_label(
    const char *prefix,
    uint8_t *out_buf,
    size_t out_cap,
    size_t *out_len) {
    static const char kHexDigits[] = "0123456789abcdef";
    uint8_t rand_bytes[16];
    size_t prefix_len = strlen(prefix);
    size_t hex_len = kSmokeRandIdBytes * 2;
    size_t total_len = prefix_len + hex_len;
    if (out_buf == NULL || out_len == NULL || total_len > out_cap) {
        return 0;
    }

    int rng_status = SecRandomCopyBytes(kSecRandomDefault, kSmokeRandIdBytes, rand_bytes);
    if (rng_status != errSecSuccess) {
        clear_bytes(rand_bytes, sizeof(rand_bytes));
        fprintf(stdout, "step=preflight status=fail reason=rng_error osstatus=%d\n", rng_status);
        return 0;
    }

    memcpy(out_buf, prefix, prefix_len);
    for (size_t i = 0; i < kSmokeRandIdBytes; i++) {
        uint8_t b = rand_bytes[i];
        out_buf[prefix_len + (i * 2)] = (uint8_t)kHexDigits[(b >> 4) & 0x0FU];
        out_buf[prefix_len + (i * 2) + 1] = (uint8_t)kHexDigits[b & 0x0FU];
    }
    clear_bytes(rand_bytes, sizeof(rand_bytes));
    *out_len = total_len;
    return 1;
}

static int has_prod_prefix(const uint8_t *buf, size_t len) {
    size_t prefix_len = sizeof(kProdNamespacePrefix) - 1;
    if (len < prefix_len) {
        return 0;
    }
    return memcmp(buf, kProdNamespacePrefix, prefix_len) == 0;
}

static API_AVAILABLE(macos(10.15)) LAContext *new_non_interactive_context(void) {
    LAContext *ctx = [[LAContext alloc] init];
    if (ctx == nil) {
        return nil;
    }
    ctx.interactionNotAllowed = YES;
    if (!ctx.interactionNotAllowed) {
        [ctx invalidate];
        return nil;
    }
    return ctx;
}

static API_AVAILABLE(macos(10.15)) int delete_by_persistent_ref(
    NSData *persistent_ref,
    OSStatus *out_status) {
    if (out_status == NULL) {
        return 0;
    }
    *out_status = errSecParam;
    if (persistent_ref == nil || persistent_ref.length == 0U || persistent_ref.bytes == NULL) {
        return 0;
    }

    LAContext *ctx = new_non_interactive_context();
    if (ctx == nil) {
        *out_status = errSecInteractionNotAllowed;
        return 0;
    }

    /*
     * Delete solely by the exact persistent reference returned by SecItemAdd.
     * kSecClass, kSecAttrService, kSecAttrAccount, and kSecMatchLimit are intentionally
     * omitted so mass deletion is impossible.
     */
    NSDictionary *delete_query = @{
        (__bridge id)kSecValuePersistentRef : persistent_ref,
        (__bridge id)kSecUseDataProtectionKeychain : (__bridge id)kCFBooleanTrue,
        (__bridge id)kSecUseAuthenticationContext : ctx,
        (__bridge id)kSecAttrSynchronizable : (__bridge id)kCFBooleanFalse,
    };

    OSStatus status = SecItemDelete((__bridge CFDictionaryRef)delete_query);
    [ctx invalidate];
    ctx = nil;
    *out_status = status;
    return status == errSecSuccess ? 1 : 0;
}

static int report_absent_check(const char *step, int32_t code, const uint8_t *buf, int *exit_code) {
    if (code == GUANXID_KEYCHAIN_MISSING_ENTITLEMENT) {
        fprintf(stdout, "step=%s status=fail code=%" PRId32 " reason=missing_entitlement\n", step, code);
        *exit_code = kSmokeExitMissingEntitlement;
        return 0;
    }
    if (code != GUANXID_KEYCHAIN_NOT_FOUND) {
        fprintf(stdout, "step=%s status=fail code=%" PRId32 " reason=unexpected_status\n", step, code);
        *exit_code = kSmokeExitFail;
        return 0;
    }
    if (!is_all_zero(buf, kSmokeKeyLen)) {
        fprintf(stdout, "step=%s status=fail reason=buffer_not_zero\n", step);
        *exit_code = kSmokeExitFail;
        return 0;
    }
    fprintf(stdout, "step=%s status=ok code=%" PRId32 "\n", step, code);
    return 1;
}

int main(void) {
    @autoreleasepool {
        if (@available(macOS 10.15, *)) {
            uint8_t service[kSmokeLabelCap];
            uint8_t account_a[kSmokeLabelCap];
            uint8_t account_b[kSmokeLabelCap];
            size_t service_len = 0;
            size_t account_a_len = 0;
            size_t account_b_len = 0;

            uint8_t secret[kSmokeKeyLen];
            uint8_t read_key[kSmokeKeyLen];
            uint8_t other_key[kSmokeKeyLen];
            clear_bytes(service, sizeof(service));
            clear_bytes(account_a, sizeof(account_a));
            clear_bytes(account_b, sizeof(account_b));
            clear_bytes(secret, sizeof(secret));
            clear_bytes(read_key, sizeof(read_key));
            clear_bytes(other_key, sizeof(other_key));

            NSData *created_persistent_ref = nil;
            int exit_code = kSmokeExitFail;

            do {
                if (!format_random_label(kServicePrefix, service, sizeof(service), &service_len) ||
                    !format_random_label(kAccountAPrefix, account_a, sizeof(account_a), &account_a_len) ||
                    !format_random_label(kAccountBPrefix, account_b, sizeof(account_b), &account_b_len)) {
                    exit_code = kSmokeExitSetupError;
                    break;
                }

                if (has_prod_prefix(service, service_len) ||
                    (account_a_len == account_b_len && memcmp(account_a, account_b, account_a_len) == 0)) {
                    fputs("step=preflight status=fail reason=namespace_guard\n", stdout);
                    exit_code = kSmokeExitSetupError;
                    break;
                }

                int rng_status = SecRandomCopyBytes(kSecRandomDefault, kSmokeKeyLen, secret);
                if (rng_status != errSecSuccess) {
                    fprintf(stdout, "step=preflight status=fail reason=rng_error osstatus=%d\n", rng_status);
                    exit_code = kSmokeExitSetupError;
                    break;
                }
                if (is_all_zero(secret, kSmokeKeyLen)) {
                    fputs("step=preflight status=fail reason=rng_all_zero\n", stdout);
                    exit_code = kSmokeExitSetupError;
                    break;
                }

                NSString *service_str = [[NSString alloc] initWithBytes:service
                                                                 length:service_len
                                                               encoding:NSUTF8StringEncoding];
                NSString *account_a_str = [[NSString alloc] initWithBytes:account_a
                                                                   length:account_a_len
                                                                 encoding:NSUTF8StringEncoding];
                if (service_str == nil || account_a_str == nil) {
                    fputs("step=preflight status=fail reason=utf8_error\n", stdout);
                    exit_code = kSmokeExitSetupError;
                    break;
                }
                fputs("step=preflight status=ok\n", stdout);

                /* 1. Verify target item is initially absent via the real shim. */
                memset(read_key, 0xCC, kSmokeKeyLen);
                int32_t absent_code = guanxid_macos_copy_trust_hmac_key(
                    service, service_len, account_a, account_a_len, read_key);
                if (!report_absent_check("absent", absent_code, read_key, &exit_code)) {
                    break;
                }

                /* 2. Add one non-synchronizable Data Protection Keychain item and capture persistent ref. */
                LAContext *add_ctx = new_non_interactive_context();
                if (add_ctx == nil) {
                    fputs("step=add status=fail reason=context_unavailable\n", stdout);
                    exit_code = kSmokeExitSetupError;
                    break;
                }
                NSMutableData *secret_data = [NSMutableData dataWithBytes:secret length:kSmokeKeyLen];
                if (secret_data == nil || secret_data.length != kSmokeKeyLen) {
                    [add_ctx invalidate];
                    add_ctx = nil;
                    fputs("step=add status=fail reason=alloc_failed\n", stdout);
                    exit_code = kSmokeExitSetupError;
                    break;
                }
                NSDictionary *add_query = @{
                    (__bridge id)kSecClass : (__bridge id)kSecClassGenericPassword,
                    (__bridge id)kSecAttrService : service_str,
                    (__bridge id)kSecAttrAccount : account_a_str,
                    (__bridge id)kSecAttrAccessible :
                        (__bridge id)kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
                    (__bridge id)kSecAttrSynchronizable : (__bridge id)kCFBooleanFalse,
                    (__bridge id)kSecUseDataProtectionKeychain : (__bridge id)kCFBooleanTrue,
                    (__bridge id)kSecUseAuthenticationContext : add_ctx,
                    (__bridge id)kSecValueData : secret_data,
                    (__bridge id)kSecReturnPersistentRef : (__bridge id)kCFBooleanTrue,
                };

                CFTypeRef raw_persistent_ref = NULL;
                OSStatus add_status =
                    SecItemAdd((__bridge CFDictionaryRef)add_query, &raw_persistent_ref);
                id added_obj = CFBridgingRelease(raw_persistent_ref);
                raw_persistent_ref = NULL;

                clear_bytes(secret_data.mutableBytes, secret_data.length);
                secret_data = nil;
                [add_ctx invalidate];
                add_ctx = nil;

                if (add_status == kSmokeErrSecMissingEntitlement) {
                    fprintf(
                        stdout,
                        "step=add status=fail osstatus=%" PRId32 " reason=missing_entitlement\n",
                        (int32_t)add_status);
                    exit_code = kSmokeExitMissingEntitlement;
                    break;
                }
                if (add_status != errSecSuccess) {
                    fprintf(
                        stdout,
                        "step=add status=fail osstatus=%" PRId32 " reason=keychain_error\n",
                        (int32_t)add_status);
                    exit_code = kSmokeExitFail;
                    break;
                }
                if (![added_obj isKindOfClass:[NSData class]]) {
                    fputs("step=add status=fail reason=missing_persistent_ref\n", stdout);
                    exit_code = kSmokeExitFail;
                    break;
                }
                NSData *ref_data = (NSData *)added_obj;
                if (ref_data.length == 0U || ref_data.bytes == NULL) {
                    fputs("step=add status=fail reason=missing_persistent_ref\n", stdout);
                    exit_code = kSmokeExitFail;
                    break;
                }
                created_persistent_ref = ref_data;
                fputs("step=add status=ok\n", stdout);

                /* 3. Read back via the real macos_keychain_shim.m function. */
                clear_bytes(read_key, kSmokeKeyLen);
                int32_t read_code = guanxid_macos_copy_trust_hmac_key(
                    service, service_len, account_a, account_a_len, read_key);
                if (read_code == GUANXID_KEYCHAIN_MISSING_ENTITLEMENT) {
                    fprintf(
                        stdout,
                        "step=read status=fail code=%" PRId32 " reason=missing_entitlement\n",
                        read_code);
                    exit_code = kSmokeExitMissingEntitlement;
                    break;
                }
                if (read_code != GUANXID_KEYCHAIN_OK) {
                    fprintf(
                        stdout,
                        "step=read status=fail code=%" PRId32 " reason=unexpected_status\n",
                        read_code);
                    exit_code = kSmokeExitFail;
                    break;
                }
                fprintf(stdout, "step=read status=ok code=%" PRId32 "\n", read_code);

                /* 4. Verify exact 32-byte match in constant time. */
                int matched = bytes_equal_ct(read_key, secret, kSmokeKeyLen);
                clear_bytes(read_key, kSmokeKeyLen);
                if (!matched) {
                    fputs("step=match status=fail reason=mismatch\n", stdout);
                    exit_code = kSmokeExitFail;
                    break;
                }
                fputs("step=match status=ok\n", stdout);

                /* 5. Verify a different account cannot see the item. */
                memset(other_key, 0xCC, kSmokeKeyLen);
                int32_t other_code = guanxid_macos_copy_trust_hmac_key(
                    service, service_len, account_b, account_b_len, other_key);
                if (!report_absent_check("other_account", other_code, other_key, &exit_code)) {
                    break;
                }

                exit_code = kSmokeExitPass;
            } while (0);

            clear_bytes(secret, sizeof(secret));
            clear_bytes(read_key, sizeof(read_key));
            clear_bytes(other_key, sizeof(other_key));

            /* 6. Always delete the exact created item by its persistent ref (never mass delete). */
            if (created_persistent_ref != nil) {
                OSStatus del_status = errSecParam;
                int deleted = delete_by_persistent_ref(created_persistent_ref, &del_status);
                created_persistent_ref = nil;
                if (!deleted) {
                    if (del_status == kSmokeErrSecMissingEntitlement) {
                        fprintf(
                            stdout,
                            "step=cleanup status=fail osstatus=%" PRId32
                            " reason=missing_entitlement\n",
                            (int32_t)del_status);
                    } else {
                        fprintf(
                            stdout,
                            "step=cleanup status=fail osstatus=%" PRId32 " reason=delete_failed\n",
                            (int32_t)del_status);
                    }
                    exit_code = kSmokeExitFail;
                } else {
                    fprintf(stdout, "step=cleanup status=ok osstatus=%" PRId32 "\n", (int32_t)del_status);

                    /* 7. Re-verify the deleted item is no longer readable via the real shim. */
                    memset(read_key, 0xCC, kSmokeKeyLen);
                    int32_t post_code = guanxid_macos_copy_trust_hmac_key(
                        service, service_len, account_a, account_a_len, read_key);
                    int post_exit = kSmokeExitPass;
                    if (!report_absent_check("post_delete_absent", post_code, read_key, &post_exit)) {
                        if (exit_code == kSmokeExitPass) {
                            exit_code = post_exit;
                        }
                    }
                    clear_bytes(read_key, sizeof(read_key));
                }
            }

            clear_bytes(service, sizeof(service));
            clear_bytes(account_a, sizeof(account_a));
            clear_bytes(account_b, sizeof(account_b));

            fprintf(stdout, "result=%s\n", exit_code == kSmokeExitPass ? "PASS" : "FAIL");
            return exit_code;
        } else {
            fputs("step=preflight status=fail reason=unsupported_os\n", stdout);
            fputs("result=FAIL\n", stdout);
            return kSmokeExitUnsupportedOs;
        }
    }
}
