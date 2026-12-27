#import <Foundation/Foundation.h>

// UI phases reported to SwiftUI. Keep in sync with ContentView.swift.
typedef NS_ENUM(NSInteger, FluidityPhase) {
    FluidityPhaseIdle = 0,
    FluidityPhaseKASLR = 1,
    FluidityPhaseExploit = 2,
    FluidityPhaseFind = 3,
    FluidityPhaseRemoteCall = 4,   // applying settings... (1/3)
    FluidityPhaseDone = 5,
    FluidityPhaseFailed = 6,
    FluidityPhaseRemoteCall2 = 7,  // applying settings... (2/3)
    FluidityPhaseRemoteCall3 = 8,  // applying settings... (3/3)
};

/// YES only on device/build pairs with an exact Terminus profile and an exact
/// RemoteCall offset table (arm64e.x1 and A16/H15G 24B119).
BOOL FluidityIsSupportedDevice(void);

/// Three-state view for the UI: a device can be registered in the target table
/// (so the app can explain what it is) without being armed, because its ANE
/// carriers or RemoteCall globals have not been calibrated for that build.
typedef NS_ENUM(NSInteger, FluiditySupportState) {
    FluiditySupportStateUnsupported = 0,
    FluiditySupportStatePendingCalibration = 1,
    FluiditySupportStateSupported = 2,
};

FluiditySupportState FluidityCurrentSupportState(void);

/// Human-readable profile name for the running device/build, e.g.
/// "ipad13,8-24A446", or an empty string when nothing is registered.
NSString *FluidityCurrentProfileName(void);

/// Runs KASLR, the kernel exploit (via the KRW engine), and then applies
/// SpringBoard animation speed settings through RemoteCall. Executes on a
/// background queue; the block is called on that queue and must hop to the
/// main queue itself.
void FluidityApplyAnimationSpeed(BOOL enabled, double openSpeed,
                                 double closeSpeed, BOOL syncHome,
                                 void (^phase)(FluidityPhase phase));
