// Declarations for all user-facing strings of mie-ui.
// Every literal lives in ui_strings.cpp so all wording can be reviewed in one file.
#pragma once

#include <array>

namespace mie::ui::strings {

extern const char* const kProductName;
extern const char* const kSettingsOrg;
extern const char* const kSettingsApp;
extern const char* const kCliUsage;

// One window per user (single_instance.hpp)
extern const char* const kSecondLaunchShown;
extern const char* const kSecondLaunchNotAnswering;
extern const char* const kAlreadyOpenNotAnsweringDialog;
extern const char* const kShownBySecondLaunch;
extern const char* const kSingleInstanceUnchecked;
extern const char* const kRaiseWithServerTime;
extern const char* const kRaiseNoServerTime;

// Header & workstation chrome
extern const char* const kHeaderBrand;
extern const char* const kHeaderSubtitle;
extern const char* const kHeaderVersionDefault;
extern const char* const kHeaderEngineOffline;
extern const char* const kPanelInspectionTitle;
extern const char* const kPanelResultsTitle;
extern const char* const kPanelActivityTitle;
extern const char* const kPanelSystemTitle;
extern const char* const kPanelQuarantineTitle;
extern const char* const kPanelTrustedTitle;
extern const char* const kPanelAboutTitle;
extern const char* const kDropPrimary;
extern const char* const kDropSecondary;
extern const char* const kScanPathPlaceholder;
extern const char* const kScanClearButton;
extern const char* const kScanProgressStage;
extern const char* const kScanSelectedFilePrefix;
extern const char* const kScanSelectedTypePrefix;
extern const char* const kScanSelectedSizePending;
extern const char* const kScanEmptyTitle;
extern const char* const kScanEmptySubtitle;
extern const char* const kScanLocationPrefix;
extern const char* const kScanSizePrefix;
extern const char* const kScanDurationPrefix;
extern const char* const kScanTimestampPrefix;
extern const char* const kActivityEmpty;
extern const char* const kActivityColTime;
extern const char* const kActivityColFile;
extern const char* const kActivityColVerdict;
extern const char* const kActivityColScore;
extern const char* const kActivityColDuration;
extern const char* const kTabState;
extern const char* const kTabScan;
extern const char* const kTabQuarantine;
extern const char* const kTabTrusted;
extern const char* const kTabAbout;

// Fixed service / channel notices
extern const char* const kCheckingService;
extern const char* const kStartingService;
extern const char* const kServiceNotRunning;
extern const char* const kHeldByOtherAccount;
extern const char* const kBadServiceAnswer;
extern const char* const kEngineAbsentNotice;
extern const char* const kNotAvailableInBuild;

// State panel labels and values
extern const char* const kButtonRefresh;
extern const char* const kButtonStartService;
extern const char* const kLabelServiceVersionPrefix;
extern const char* const kLabelEngineStatePrefix;
extern const char* const kLabelLastRefreshPrefix;
extern const char* const kLabelLastRefreshNever;
extern const char* const kFolderWatchingOn;
extern const char* const kFolderWatchingOff;
extern const char* const kRulesOn;
extern const char* const kRulesDegraded;
extern const char* const kRulesOff;

// Tray tooltip and menu strings
extern const char* const kTrayChecking;
extern const char* const kTrayServiceNotRunning;
extern const char* const kTrayBadAnswer;
extern const char* const kTrayPrefix;
extern const char* const kTrayJoiner;
extern const char* const kTrayMenuOpen;
extern const char* const kTrayMenuRefresh;
extern const char* const kTrayMenuQuit;

// Scan panel
extern const char* const kScanPathPrompt;
extern const char* const kScanChooseButton;
extern const char* const kScanDialogTitle;
extern const char* const kScanSubmitButton;
extern const char* const kScanWaiting;
extern const char* const kScanEmptyPath;
extern const char* const kScanSubjectPrefix;
extern const char* const kScanSha256Prefix;
extern const char* const kScanStatePrefix;
extern const char* const kScanStateNotFullyNote;
extern const char* const kScanStateNotScannedNote;
extern const char* const kScanReasonPrefix;
extern const char* const kScanVerdictPrefix;
extern const char* const kScanNoVerdict;
extern const char* const kScanScorePrefix;
extern const char* const kScanEngineVersionPrefix;
extern const char* const kScanProfilePrefix;
extern const char* const kScanRulesStatePrefix;
extern const char* const kScanFindingsHeading;
extern const char* const kScanNoFindings;
extern const char* const kFindingColCategory;
extern const char* const kFindingColFamily;
extern const char* const kFindingColWeight;
extern const char* const kFindingColFloor;
extern const char* const kFindingColDescription;
extern const char* const kFloorYes;
extern const char* const kFloorNo;

// Quarantine panel
extern const char* const kQuarantineRefreshButton;
extern const char* const kQuarantineRestoreButton;
extern const char* const kQuarantineDeleteButton;
extern const char* const kQuarantineAddButton;
extern const char* const kQuarantineEmpty;
extern const char* const kQuarantineColId;
extern const char* const kQuarantineColPath;
extern const char* const kQuarantineColVerdict;
extern const char* const kQuarantineColScore;
extern const char* const kQuarantineColSha256;
extern const char* const kQuarantineColTime;
extern const char* const kQuarantineConfirmTitle;
extern const char* const kQuarantineConfirmAdd;
extern const char* const kQuarantineConfirmRestore;
extern const char* const kQuarantineConfirmDelete;
extern const char* const kQuarantineAddedPrefix;
extern const char* const kQuarantineRestoredPrefix;
extern const char* const kQuarantineDeleted;
extern const char* const kQuarantineRefusedPrefix;

// Trusted files panel
extern const char* const kTrustedRefreshButton;

// About and limits panel
extern const char* const kAboutHeading;
extern const char* const kAboutAccountsSentence;
extern const char* const kAboutScopeSentence;
extern const char* const kAboutPreviewSentence;
extern const char* const kAboutLicenceNote;
extern const char* const kAboutOpenLicencesButton;
extern const char* const kLicenceNotInstalled;
extern const char* const kLicenceOpened;

struct NamedText {
    const char* name;
    const char* value;
};

// Every user-facing text constant for automated word auditing (T-8).
std::array<NamedText, 128> all_texts();

}  // namespace mie::ui::strings
