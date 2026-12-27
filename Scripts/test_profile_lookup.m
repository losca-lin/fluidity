// Host-side check for the three-state support logic.
//
// The device/build lookup is pure C, so it can be exercised on macOS without a
// device: this asserts that a supported tuple really is armed, that a
// registered-but-pending tuple (iPad13,8 / iPad13,9 on 24A446) exists and
// carries no carrier capabilities, and that an unknown tuple resolves to NULL.
//
// Build and run: Scripts/test_profile_lookup.sh
#import <Foundation/Foundation.h>

#import "krw.h"
#import "target_profile.h"

static int failures;

static void Expect(const char *label, BOOL condition, NSString *detail) {
    if (condition) {
        printf("  ok  %s %s\n", label, detail.length ? detail.UTF8String : "");
        return;
    }
    printf("  FAIL %s %s\n", label, detail.UTF8String);
    failures += 1;
}

static const KRWTargetProfile *Lookup(NSString *machine, NSString *build) {
    return KRWTargetProfileFind(machine, build);
}

int main(void) {
    @autoreleasepool {
        printf("profile lookup\n");

        const KRWTargetProfile *supported = Lookup(@"iPhone15,3", @"24B119");
        Expect("iPhone15,3/24B119 exists", supported != NULL, @"");
        Expect("iPhone15,3/24B119 is armed",
               supported &&
                   (supported->capabilities & KRWCapabilityArbitraryMappedRead),
               supported ? KRWTargetProfileName(supported) : @"");

        const KRWTargetProfile *pending = Lookup(@"iPad13,8", @"24A446");
        Expect("iPad13,8/24A446 is registered", pending != NULL, @"");
        Expect("iPad13,8/24A446 is not armed",
               pending &&
                   !(pending->capabilities & KRWCapabilityArbitraryMappedRead) &&
                   !(pending->capabilities & KRWCapabilityArbitraryMappedWrite),
               pending ? KRWTargetProfileName(pending) : @"");

        const KRWTargetProfile *cell = Lookup(@"iPad13,9", @"24A446");
        Expect("iPad13,9/24A446 is registered and not armed",
               cell &&
                   !(cell->capabilities & KRWCapabilityArbitraryMappedRead),
               cell ? KRWTargetProfileName(cell) : @"");

        // A pending profile must never advertise a carrier bit that would let
        // krw_init run ANE carriers over another kernel's geometry.
        if (pending) {
            const uint64_t carrierBits =
                KRWCapabilityBootKCRead | KRWCapabilityBootKCWrite |
                KRWCapabilityArbitraryMappedRead |
                KRWCapabilityArbitraryMappedWrite;
            Expect("iPad13,8/24A446 carries no kernel I/O bits",
                   (pending->capabilities & carrierBits) == 0,
                   [NSString stringWithFormat:@"capabilities=0x%llx",
                       (unsigned long long)pending->capabilities]);
        }

        Expect("unknown device resolves to NULL",
               Lookup(@"iPad13,8", @"24A999") == NULL, @"");

        printf(failures ? "FAILED %d\n" : "PASSED\n", failures);
        return failures ? 1 : 0;
    }
}
