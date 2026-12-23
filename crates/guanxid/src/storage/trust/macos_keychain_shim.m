#if !defined(__STDC_WANT_LIB_EXT1__)
#define __STDC_WANT_LIB_EXT1__ 1
#endif

#import <TargetConditionals.h>

#if !defined(__APPLE__) || !TARGET_OS_OSX
#error "macos_keychain_shim.m must only be compiled for macOS"
#endif

#import <CoreFoundation/CoreFoundation.h>
#import <Foundation/Foundation.h>
#import <LocalAuthentication/LocalAuthentication.h>
#import <Security/Security.h>

#include <stddef.h>
#include <stdint.h>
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

static const size_t kGuanxidKeyLen = 32;
static const size_t kGuanxidMaxLabelLen = 1024;
/* errSecMissingEntitlement (-34018) */
static const OSStatus kGuanxidErrSecMissingEntitlement = -34018;

int32_t guanxid_macos_copy_trust_hmac_key(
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

static NSString *validated_utf8_string(const uint8_t *bytes, size_t len) {
    if (bytes == NULL || len == 0 || len > kGuanxidMaxLabelLen) {
        return nil;
    }
    if (memchr(bytes, '\0', len) != NULL) {
        return nil;
    }
    NSString *value = [[NSString alloc] initWithBytes:bytes
                                               length:len
                                             encoding:NSUTF8StringEncoding];
    if (value == nil || value.length == 0) {
        return nil;
    }
    return value;
}

static int32_t map_os_status(OSStatus status) {
    if (status == errSecItemNotFound) {
        return GUANXID_KEYCHAIN_NOT_FOUND;
    }
    if (status == errSecInteractionNotAllowed) {
        return GUANXID_KEYCHAIN_INTERACTION_NOT_ALLOWED;
    }
    if (status == kGuanxidErrSecMissingEntitlement) {
        return GUANXID_KEYCHAIN_MISSING_ENTITLEMENT;
    }
    return GUANXID_KEYCHAIN_ERROR;
}

static BOOL string_matches_utf8(
    id candidate,
    NSString *expected_str,
    const uint8_t *expected_bytes,
    size_t expected_len) {
    if (![candidate isKindOfClass:[NSString class]]) {
        return NO;
    }
    NSString *actual = (NSString *)candidate;
    if (![actual isEqualToString:expected_str]) {
        return NO;
    }
    NSData *actual_utf8 = [actual dataUsingEncoding:NSUTF8StringEncoding];
    if (actual_utf8 == nil || actual_utf8.length != expected_len || actual_utf8.bytes == NULL) {
        return NO;
    }
    return memcmp(actual_utf8.bytes, expected_bytes, expected_len) == 0;
}

int32_t guanxid_macos_copy_trust_hmac_key(
    const uint8_t *service,
    size_t service_len,
    const uint8_t *account,
    size_t account_len,
    uint8_t out_key[32]) {
    if (out_key == NULL) {
        return GUANXID_KEYCHAIN_INVALID_INPUT;
    }
    clear_bytes(out_key, kGuanxidKeyLen);

    @autoreleasepool {
        if (@available(macOS 10.15, *)) {
            NSString *service_str = validated_utf8_string(service, service_len);
            NSString *account_str = validated_utf8_string(account, account_len);
            if (service_str == nil || account_str == nil) {
                return GUANXID_KEYCHAIN_INVALID_INPUT;
            }

            LAContext *ctx = [[LAContext alloc] init];
            if (ctx == nil) {
                return GUANXID_KEYCHAIN_CONTEXT_FLAG_FAILED;
            }
            ctx.interactionNotAllowed = YES;
            if (!ctx.interactionNotAllowed) {
                [ctx invalidate];
                ctx = nil;
                return GUANXID_KEYCHAIN_CONTEXT_FLAG_FAILED;
            }

            int32_t rc = GUANXID_KEYCHAIN_ERROR;
            do {
                /*
                 * Stage 1: query persistent references only. For password items,
                 * SecItemCopyMatching forbids combining kSecReturnData with kSecMatchLimitAll.
                 */
                NSDictionary *ref_query = @{
                    (__bridge id)kSecClass : (__bridge id)kSecClassGenericPassword,
                    (__bridge id)kSecAttrService : service_str,
                    (__bridge id)kSecAttrAccount : account_str,
                    (__bridge id)kSecUseDataProtectionKeychain : (__bridge id)kCFBooleanTrue,
                    (__bridge id)kSecUseAuthenticationContext : ctx,
                    (__bridge id)kSecAttrSynchronizable : (__bridge id)kCFBooleanFalse,
                    (__bridge id)kSecReturnPersistentRef : (__bridge id)kCFBooleanTrue,
                    (__bridge id)kSecMatchLimit : (__bridge id)kSecMatchLimitAll,
                };

                CFTypeRef raw_ref_result = NULL;
                OSStatus ref_status =
                    SecItemCopyMatching((__bridge CFDictionaryRef)ref_query, &raw_ref_result);
                id ref_result = CFBridgingRelease(raw_ref_result);
                raw_ref_result = NULL;

                if (ref_status != errSecSuccess) {
                    rc = map_os_status(ref_status);
                    break;
                }
                if (![ref_result isKindOfClass:[NSArray class]]) {
                    rc = GUANXID_KEYCHAIN_ERROR;
                    break;
                }

                NSArray *refs = (NSArray *)ref_result;
                if (refs.count == 0U) {
                    rc = GUANXID_KEYCHAIN_NOT_FOUND;
                    break;
                }
                if (refs.count > 1U) {
                    rc = GUANXID_KEYCHAIN_AMBIGUOUS;
                    break;
                }

                id ref_item = refs[0];
                if (![ref_item isKindOfClass:[NSData class]]) {
                    rc = GUANXID_KEYCHAIN_ERROR;
                    break;
                }
                NSData *persistent_ref = (NSData *)ref_item;
                if (persistent_ref.length == 0U || persistent_ref.bytes == NULL) {
                    rc = GUANXID_KEYCHAIN_ERROR;
                    break;
                }

                if (!ctx.interactionNotAllowed) {
                    rc = GUANXID_KEYCHAIN_CONTEXT_FLAG_FAILED;
                    break;
                }

                /*
                 * Stage 2: bind directly to the single persistent reference and fetch attributes
                 * alongside data with kSecMatchLimitOne in the same non-interactive context.
                 */
                NSDictionary *item_query = @{
                    (__bridge id)kSecValuePersistentRef : persistent_ref,
                    (__bridge id)kSecUseDataProtectionKeychain : (__bridge id)kCFBooleanTrue,
                    (__bridge id)kSecUseAuthenticationContext : ctx,
                    (__bridge id)kSecAttrSynchronizable : (__bridge id)kCFBooleanFalse,
                    (__bridge id)kSecReturnAttributes : (__bridge id)kCFBooleanTrue,
                    (__bridge id)kSecReturnData : (__bridge id)kCFBooleanTrue,
                    (__bridge id)kSecMatchLimit : (__bridge id)kSecMatchLimitOne,
                };

                CFTypeRef raw_item_result = NULL;
                OSStatus item_status =
                    SecItemCopyMatching((__bridge CFDictionaryRef)item_query, &raw_item_result);
                id item_result = CFBridgingRelease(raw_item_result);
                raw_item_result = NULL;

                if (item_status != errSecSuccess) {
                    rc = map_os_status(item_status);
                    break;
                }
                if (![item_result isKindOfClass:[NSDictionary class]]) {
                    rc = GUANXID_KEYCHAIN_ERROR;
                    break;
                }

                NSDictionary *attrs = (NSDictionary *)item_result;
                id returned_class = attrs[(__bridge id)kSecClass];
                if (returned_class != nil &&
                    (![returned_class isKindOfClass:[NSString class]] ||
                     ![(NSString *)returned_class
                         isEqualToString:(__bridge NSString *)kSecClassGenericPassword])) {
                    rc = GUANXID_KEYCHAIN_ERROR;
                    break;
                }
                if (!string_matches_utf8(
                        attrs[(__bridge id)kSecAttrService],
                        service_str,
                        service,
                        service_len)) {
                    rc = GUANXID_KEYCHAIN_ERROR;
                    break;
                }
                if (!string_matches_utf8(
                        attrs[(__bridge id)kSecAttrAccount],
                        account_str,
                        account,
                        account_len)) {
                    rc = GUANXID_KEYCHAIN_ERROR;
                    break;
                }
                id returned_sync = attrs[(__bridge id)kSecAttrSynchronizable];
                if (returned_sync != nil &&
                    (![returned_sync isKindOfClass:[NSNumber class]] ||
                     ![(NSNumber *)returned_sync isEqualToNumber:@NO])) {
                    rc = GUANXID_KEYCHAIN_ERROR;
                    break;
                }

                id data_obj = attrs[(__bridge id)kSecValueData];
                if (![data_obj isKindOfClass:[NSData class]]) {
                    rc = GUANXID_KEYCHAIN_ERROR;
                    break;
                }

                NSData *data = (NSData *)data_obj;
                if (data.length != kGuanxidKeyLen) {
                    rc = GUANXID_KEYCHAIN_INVALID_LENGTH;
                    break;
                }

                const void *raw_bytes = data.bytes;
                if (raw_bytes == NULL) {
                    rc = GUANXID_KEYCHAIN_ERROR;
                    break;
                }

                memcpy(out_key, raw_bytes, kGuanxidKeyLen);
                rc = GUANXID_KEYCHAIN_OK;
            } while (0);

            [ctx invalidate];
            ctx = nil;

            if (rc != GUANXID_KEYCHAIN_OK) {
                clear_bytes(out_key, kGuanxidKeyLen);
            }
            return rc;
        } else {
            clear_bytes(out_key, kGuanxidKeyLen);
            return GUANXID_KEYCHAIN_UNSUPPORTED_OS;
        }
    }
}
