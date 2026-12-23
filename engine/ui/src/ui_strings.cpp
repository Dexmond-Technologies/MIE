// Single source file holding all user-facing text of Dexmond MIE (mie-ui).
// Reviewed by humans and checked automatically by acceptance test T-8.
#include "ui_strings.hpp"

#include "mie/channel/transport.hpp"

namespace mie::ui::strings {

const char* const kProductName = "Dexmond MIE";
const char* const kSettingsOrg = "Dexmond Technologies";
const char* const kSettingsApp = "Dexmond MIE";
const char* const kCliUsage = "usage: mie-ui [--endpoint NAME]";

const char* const kSecondLaunchShown = "mie-ui: MIE is already open; showing that window";
const char* const kSecondLaunchNotAnswering = "mie-ui: MIE is already open but not responding";
const char* const kAlreadyOpenNotAnsweringDialog =
    "MIE is already open but not responding. Quit it from its tray icon, or sign out and in again, then open MIE.";
const char* const kShownBySecondLaunch = "mie-ui: shown again by a second launch";
const char* const kSingleInstanceUnchecked = "mie-ui: could not check for another open MIE window; starting anyway:";
const char* const kRaiseWithServerTime = "mie-ui: raise with a fresh X server time";
const char* const kRaiseNoServerTime = "mie-ui: raise without a fresh X server time (none available)";

const char* const kHeaderBrand = "DEXMOND MIE";
const char* const kHeaderSubtitle = "Malware Inspection Engine";
const char* const kHeaderVersionDefault = "V1.1.2";
const char* const kHeaderEngineOffline = "Engine: offline";
const char* const kPanelInspectionTitle = "FILE INSPECTION WORKSPACE";
const char* const kPanelResultsTitle = "INSPECTION RESULTS";
const char* const kPanelActivityTitle = "SESSION ACTIVITY";
const char* const kPanelSystemTitle = "ENGINE & SYSTEM STATUS";
const char* const kPanelQuarantineTitle = "QUARANTINE";
const char* const kPanelTrustedTitle = "TRUSTED FILES";
const char* const kPanelAboutTitle = "ABOUT & LIMITS";
const char* const kDropPrimary = "Drop a file here to inspect";
const char* const kDropSecondary = "Or click to browse local files (path sent to service without opening)";
const char* const kScanPathPlaceholder = "Select or drop a local file path to inspect...";
const char* const kScanClearButton = "CLEAR";
const char* const kScanProgressStage = "Inspecting file in isolated worker...";
const char* const kScanSelectedFilePrefix = "Selected: ";
const char* const kScanSelectedTypePrefix = "Type: ";
const char* const kScanSelectedSizePending = "Size: pending scan";
const char* const kScanEmptyTitle = "Ready for file inspection";
const char* const kScanEmptySubtitle =
    "Drop a file or choose a path above to inspect indicators, hashes, and rule matches.";
const char* const kScanLocationPrefix = "Location: ";
const char* const kScanSizePrefix = "Size: ";
const char* const kScanDurationPrefix = "Duration: ";
const char* const kScanTimestampPrefix = "Scanned at: ";
const char* const kActivityEmpty = "No inspections recorded in this session yet.";
const char* const kActivityColTime = "Time";
const char* const kActivityColFile = "File";
const char* const kActivityColVerdict = "Verdict";
const char* const kActivityColScore = "Score";
const char* const kActivityColDuration = "Duration";
const char* const kTabState = "State";
const char* const kTabScan = "Scan a file...";
const char* const kTabQuarantine = "Quarantine";
const char* const kTabTrusted = "Trusted files";
const char* const kTabAbout = "About and limits";

const char* const kCheckingService = "Checking MIE's background service...";
const char* const kStartingService = "Starting MIE's background service...";
const char* const kServiceNotRunning = "MIE's background service is not running.";
const char* const kHeldByOtherAccount = mie::channel::kHeldByOtherAccountMessage;
const char* const kBadServiceAnswer =
    "MIE's background service gave an answer this program does not understand.";
const char* const kEngineAbsentNotice =
    "The scan engine is not part of this build. Nothing is being scanned.";
const char* const kNotAvailableInBuild = "Not available in this build.";

const char* const kButtonRefresh = "Refresh";
const char* const kButtonStartService = "Start service";
const char* const kLabelServiceVersionPrefix = "Service version: ";
const char* const kLabelEngineStatePrefix = "Engine state: ";
const char* const kLabelLastRefreshPrefix = "Last refresh: ";
const char* const kLabelLastRefreshNever = "Last refresh: --";
const char* const kFolderWatchingOn = "Folder watching: on";
const char* const kFolderWatchingOff = "Folder watching: off";
const char* const kRulesOn = "Rules: ON";
const char* const kRulesDegraded = "Rules: DEGRADED";
const char* const kRulesOff = "Rules: OFF";

const char* const kTrayChecking = "Dexmond MIE: checking service";
const char* const kTrayServiceNotRunning = "Dexmond MIE: service not running";
const char* const kTrayBadAnswer =
    "Dexmond MIE: MIE's background service gave an answer this program does not understand.";
const char* const kTrayPrefix = "Dexmond MIE \xE2\x80\x94 ";
const char* const kTrayJoiner = " | ";
const char* const kTrayMenuOpen = "Open window";
const char* const kTrayMenuRefresh = "Refresh";
const char* const kTrayMenuQuit = "Quit window program";

const char* const kScanPathPrompt = "File path to send to the service:";
const char* const kScanChooseButton = "SELECT FILE";
const char* const kScanDialogTitle = "Select a file path";
const char* const kScanSubmitButton = "SCAN";
const char* const kScanWaiting = "Waiting for MIE's background service...";
const char* const kScanEmptyPath = "Enter or choose a file path.";
const char* const kScanSubjectPrefix = "Subject: ";
const char* const kScanSha256Prefix = "SHA-256: ";
const char* const kScanStatePrefix = "State: ";
const char* const kScanStateNotFullyNote = "Summary: not_fully_scanned (incomplete scan)";
const char* const kScanStateNotScannedNote = "Summary: not_scanned (file was not scanned)";
const char* const kScanReasonPrefix = "Reason: ";
const char* const kScanVerdictPrefix = "Verdict: ";
const char* const kScanNoVerdict = "(no verdict)";
const char* const kScanScorePrefix = "Score: ";
const char* const kScanEngineVersionPrefix = "Engine version: ";
const char* const kScanProfilePrefix = "Profile: ";
const char* const kScanRulesStatePrefix = "Rule-set state: ";
const char* const kScanFindingsHeading = "Detection Indicators & Rule Matches";
const char* const kScanNoFindings = "No findings in this result.";
const char* const kFindingColCategory = "Category";
const char* const kFindingColFamily = "Family";
const char* const kFindingColWeight = "Weight";
const char* const kFindingColFloor = "Floor";
const char* const kFindingColDescription = "Description";
const char* const kFloorYes = "yes";
const char* const kFloorNo = "no";

const char* const kQuarantineRefreshButton = "Refresh";
const char* const kQuarantineRestoreButton = "Restore selected";
const char* const kQuarantineDeleteButton = "Delete selected";
const char* const kQuarantineAddButton = "Move to quarantine...";
const char* const kQuarantineEmpty = "No files in quarantine.";
const char* const kQuarantineColId = "ID";
const char* const kQuarantineColPath = "Original path";
const char* const kQuarantineColVerdict = "Verdict";
const char* const kQuarantineColScore = "Score";
const char* const kQuarantineColSha256 = "SHA-256";
const char* const kQuarantineColTime = "Quarantined at";
const char* const kQuarantineConfirmTitle = "Confirm quarantine action";
const char* const kQuarantineConfirmAdd = "Move this file into MIE's quarantine folder?";
const char* const kQuarantineConfirmRestore = "Restore the selected file to its original path?";
const char* const kQuarantineConfirmDelete = "Permanently delete the selected quarantined file?";
const char* const kQuarantineAddedPrefix = "Moved to quarantine: ";
const char* const kQuarantineRestoredPrefix = "Restored to: ";
const char* const kQuarantineDeleted = "Quarantined item deleted.";
const char* const kQuarantineRefusedPrefix = "Quarantine action refused: ";
const char* const kTrustedRefreshButton = "Refresh";

const char* const kAboutHeading = "Dexmond MIE";
const char* const kAboutAccountsSentence =
    "Other user accounts on this computer cannot control MIE. Programs that run under your own account can.";
const char* const kAboutScopeSentence =
    "Checks Windows PE executables, Linux ELF static headers and sections, scripts, documents, and archives. Folder watching is off by default unless explicitly enabled.";
const char* const kAboutPreviewSentence =
    "Unsigned release build (v1.1.2). Verify published SHA256SUMS before installing.";
const char* const kAboutLicenceNote =
    "MIE is free; it uses Qt under the GNU LGPL version 3.";
const char* const kAboutOpenLicencesButton = "Open licence texts";
const char* const kLicenceNotInstalled = "licence texts not installed";
const char* const kLicenceOpened = "Opened licence texts folder.";

std::array<NamedText, 128> all_texts() {
    return {{
        {"kProductName", kProductName},
        {"kSettingsOrg", kSettingsOrg},
        {"kSettingsApp", kSettingsApp},
        {"kCliUsage", kCliUsage},
        {"kSecondLaunchShown", kSecondLaunchShown},
        {"kSecondLaunchNotAnswering", kSecondLaunchNotAnswering},
        {"kAlreadyOpenNotAnsweringDialog", kAlreadyOpenNotAnsweringDialog},
        {"kShownBySecondLaunch", kShownBySecondLaunch},
        {"kSingleInstanceUnchecked", kSingleInstanceUnchecked},
        {"kRaiseWithServerTime", kRaiseWithServerTime},
        {"kRaiseNoServerTime", kRaiseNoServerTime},
        {"kHeaderBrand", kHeaderBrand},
        {"kHeaderSubtitle", kHeaderSubtitle},
        {"kHeaderVersionDefault", kHeaderVersionDefault},
        {"kHeaderEngineOffline", kHeaderEngineOffline},
        {"kPanelInspectionTitle", kPanelInspectionTitle},
        {"kPanelResultsTitle", kPanelResultsTitle},
        {"kPanelActivityTitle", kPanelActivityTitle},
        {"kPanelSystemTitle", kPanelSystemTitle},
        {"kPanelQuarantineTitle", kPanelQuarantineTitle},
        {"kPanelTrustedTitle", kPanelTrustedTitle},
        {"kPanelAboutTitle", kPanelAboutTitle},
        {"kDropPrimary", kDropPrimary},
        {"kDropSecondary", kDropSecondary},
        {"kScanPathPlaceholder", kScanPathPlaceholder},
        {"kScanClearButton", kScanClearButton},
        {"kScanProgressStage", kScanProgressStage},
        {"kScanSelectedFilePrefix", kScanSelectedFilePrefix},
        {"kScanSelectedTypePrefix", kScanSelectedTypePrefix},
        {"kScanSelectedSizePending", kScanSelectedSizePending},
        {"kScanEmptyTitle", kScanEmptyTitle},
        {"kScanEmptySubtitle", kScanEmptySubtitle},
        {"kScanLocationPrefix", kScanLocationPrefix},
        {"kScanSizePrefix", kScanSizePrefix},
        {"kScanDurationPrefix", kScanDurationPrefix},
        {"kScanTimestampPrefix", kScanTimestampPrefix},
        {"kActivityEmpty", kActivityEmpty},
        {"kActivityColTime", kActivityColTime},
        {"kActivityColFile", kActivityColFile},
        {"kActivityColVerdict", kActivityColVerdict},
        {"kActivityColScore", kActivityColScore},
        {"kActivityColDuration", kActivityColDuration},
        {"kTabState", kTabState},
        {"kTabScan", kTabScan},
        {"kTabQuarantine", kTabQuarantine},
        {"kTabTrusted", kTabTrusted},
        {"kTabAbout", kTabAbout},
        {"kCheckingService", kCheckingService},
        {"kStartingService", kStartingService},
        {"kServiceNotRunning", kServiceNotRunning},
        {"kHeldByOtherAccount", kHeldByOtherAccount},
        {"kBadServiceAnswer", kBadServiceAnswer},
        {"kEngineAbsentNotice", kEngineAbsentNotice},
        {"kNotAvailableInBuild", kNotAvailableInBuild},
        {"kButtonRefresh", kButtonRefresh},
        {"kButtonStartService", kButtonStartService},
        {"kLabelServiceVersionPrefix", kLabelServiceVersionPrefix},
        {"kLabelEngineStatePrefix", kLabelEngineStatePrefix},
        {"kLabelLastRefreshPrefix", kLabelLastRefreshPrefix},
        {"kLabelLastRefreshNever", kLabelLastRefreshNever},
        {"kFolderWatchingOn", kFolderWatchingOn},
        {"kFolderWatchingOff", kFolderWatchingOff},
        {"kRulesOn", kRulesOn},
        {"kRulesDegraded", kRulesDegraded},
        {"kRulesOff", kRulesOff},
        {"kTrayChecking", kTrayChecking},
        {"kTrayServiceNotRunning", kTrayServiceNotRunning},
        {"kTrayBadAnswer", kTrayBadAnswer},
        {"kTrayPrefix", kTrayPrefix},
        {"kTrayJoiner", kTrayJoiner},
        {"kTrayMenuOpen", kTrayMenuOpen},
        {"kTrayMenuRefresh", kTrayMenuRefresh},
        {"kTrayMenuQuit", kTrayMenuQuit},
        {"kScanPathPrompt", kScanPathPrompt},
        {"kScanChooseButton", kScanChooseButton},
        {"kScanDialogTitle", kScanDialogTitle},
        {"kScanSubmitButton", kScanSubmitButton},
        {"kScanWaiting", kScanWaiting},
        {"kScanEmptyPath", kScanEmptyPath},
        {"kScanSubjectPrefix", kScanSubjectPrefix},
        {"kScanSha256Prefix", kScanSha256Prefix},
        {"kScanStatePrefix", kScanStatePrefix},
        {"kScanStateNotFullyNote", kScanStateNotFullyNote},
        {"kScanStateNotScannedNote", kScanStateNotScannedNote},
        {"kScanReasonPrefix", kScanReasonPrefix},
        {"kScanVerdictPrefix", kScanVerdictPrefix},
        {"kScanNoVerdict", kScanNoVerdict},
        {"kScanScorePrefix", kScanScorePrefix},
        {"kScanEngineVersionPrefix", kScanEngineVersionPrefix},
        {"kScanProfilePrefix", kScanProfilePrefix},
        {"kScanRulesStatePrefix", kScanRulesStatePrefix},
        {"kScanFindingsHeading", kScanFindingsHeading},
        {"kScanNoFindings", kScanNoFindings},
        {"kFindingColCategory", kFindingColCategory},
        {"kFindingColFamily", kFindingColFamily},
        {"kFindingColWeight", kFindingColWeight},
        {"kFindingColFloor", kFindingColFloor},
        {"kFindingColDescription", kFindingColDescription},
        {"kFloorYes", kFloorYes},
        {"kFloorNo", kFloorNo},
        {"kQuarantineRefreshButton", kQuarantineRefreshButton},
        {"kQuarantineRestoreButton", kQuarantineRestoreButton},
        {"kQuarantineDeleteButton", kQuarantineDeleteButton},
        {"kQuarantineAddButton", kQuarantineAddButton},
        {"kQuarantineEmpty", kQuarantineEmpty},
        {"kQuarantineColId", kQuarantineColId},
        {"kQuarantineColPath", kQuarantineColPath},
        {"kQuarantineColVerdict", kQuarantineColVerdict},
        {"kQuarantineColScore", kQuarantineColScore},
        {"kQuarantineColSha256", kQuarantineColSha256},
        {"kQuarantineColTime", kQuarantineColTime},
        {"kQuarantineConfirmTitle", kQuarantineConfirmTitle},
        {"kQuarantineConfirmAdd", kQuarantineConfirmAdd},
        {"kQuarantineConfirmRestore", kQuarantineConfirmRestore},
        {"kQuarantineConfirmDelete", kQuarantineConfirmDelete},
        {"kQuarantineAddedPrefix", kQuarantineAddedPrefix},
        {"kQuarantineRestoredPrefix", kQuarantineRestoredPrefix},
        {"kQuarantineDeleted", kQuarantineDeleted},
        {"kQuarantineRefusedPrefix", kQuarantineRefusedPrefix},
        {"kTrustedRefreshButton", kTrustedRefreshButton},
        {"kAboutHeading", kAboutHeading},
        {"kAboutAccountsSentence", kAboutAccountsSentence},
        {"kAboutScopeSentence", kAboutScopeSentence},
        {"kAboutPreviewSentence", kAboutPreviewSentence},
        {"kAboutLicenceNote", kAboutLicenceNote},
        {"kAboutOpenLicencesButton", kAboutOpenLicencesButton},
        {"kLicenceNotInstalled", kLicenceNotInstalled},
        {"kLicenceOpened", kLicenceOpened},
    }};
}

}  // namespace mie::ui::strings
