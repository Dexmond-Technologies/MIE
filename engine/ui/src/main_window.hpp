// Main window and system tray front end of Dexmond MIE (mie-ui — Arctic Intelligence V1.0).
#pragma once

#include <functional>
#include <optional>
#include <string>

#include <QAction>
#include <QCloseEvent>
#include <QFrame>
#include <QLabel>
#include <QLineEdit>
#include <QMainWindow>
#include <QMenu>
#include <QProgressBar>
#include <QPushButton>
#include <QSystemTrayIcon>
#include <QTableWidget>
#include <QTimer>
#include <QWidget>

#include "arctic_widgets.hpp"
#include "service_client.hpp"

namespace mie::ui {

struct MainWindowOptions {
    std::string endpoint_override;
    ConnectFunction connect_fn;
    std::optional<bool> tray_available_override;
    int refresh_interval_ms = 5000;
    QString licence_dir_override;
    bool persist_geometry = true;
    bool auto_initial_refresh = true;
    bool auto_start_service = true;
    // Optional confirmation callback override for headless Qt tests; default shows QMessageBox::question.
    std::function<bool(const QString&, const QString&)> confirm_fn;
};

class MainWindow : public QMainWindow {
    Q_OBJECT

public:
    explicit MainWindow(MainWindowOptions options = {}, QWidget* parent = nullptr);
    ~MainWindow() override;

    ServiceClient& serviceClient() { return client_; }
    bool hasTrayIcon() const { return tray_icon_ != nullptr; }

    // Workstation drop zone & progress controls
    DropZoneWidget* dropZone() const { return drop_zone_; }
    QWidget* scanProgressBox() const { return scan_progress_box_; }

    // Compatibility helpers for contextual panels (always visible in the 2-column workstation layout;
    // passing true triggers an immediate refresh of the corresponding backend panel).
    void setQuarantineExpanded(bool expanded);
    void setTrustedExpanded(bool expanded);
    void setAboutExpanded(bool expanded);

    // System status inspection
    QPushButton* stateRefreshButton() const { return state_refresh_button_; }
    QLabel* stateNoticeLabel() const { return state_notice_label_; }
    QWidget* stateDetailsBox() const { return state_details_box_; }
    QLabel* serviceVersionLabel() const { return service_version_label_; }
    QLabel* engineStateLabel() const { return engine_state_label_; }
    QLabel* folderWatchingLabel() const { return folder_watching_label_; }
    QLabel* rulesStateLabel() const { return rules_state_label_; }
    QString visibleStateSummaryText() const;

    // Inspection workspace & results controls
    QLineEdit* scanPathEdit() const { return scan_path_edit_; }
    QPushButton* scanChooseButton() const { return scan_choose_button_; }
    QPushButton* scanSubmitButton() const { return scan_submit_button_; }
    QPushButton* scanClearButton() const { return scan_clear_button_; }
    QLabel* scanNoticeLabel() const { return scan_notice_label_; }
    QWidget* scanResultBox() const { return scan_result_box_; }
    QLabel* scanSubjectLabel() const { return scan_subject_label_; }
    QLabel* scanLocationLabel() const { return scan_location_label_; }
    QLabel* scanSizeLabel() const { return scan_size_label_; }
    QLabel* scanDurationLabel() const { return scan_duration_label_; }
    QLabel* scanTimestampLabel() const { return scan_timestamp_label_; }
    QLabel* scanSha256Label() const { return scan_sha256_label_; }
    QLabel* scanStateLabel() const { return scan_state_label_; }
    QLabel* scanStateNoteLabel() const { return scan_state_note_label_; }
    QLabel* scanReasonLabel() const { return scan_reason_label_; }
    QLabel* scanVerdictLabel() const { return scan_verdict_label_; }
    QLabel* scanScoreLabel() const { return scan_score_label_; }
    QLabel* scanEngineVersionLabel() const { return scan_engine_version_label_; }
    QLabel* scanProfileLabel() const { return scan_profile_label_; }
    QLabel* scanRulesStateLabel() const { return scan_rules_state_label_; }
    QTableWidget* scanFindingsTable() const { return scan_findings_table_; }
    QPushButton* scanQuarantineButton() const { return scan_quarantine_button_; }
    QTableWidget* activityTable() const { return activity_table_; }
    QString visibleScanPageText() const;

    // Quarantine and Trusted contextual panels inspection
    QLabel* quarantineNoticeLabel() const { return quarantine_notice_label_; }
    QWidget* quarantineControlsBox() const { return quarantine_controls_box_; }
    QTableWidget* quarantineTable() const { return quarantine_table_; }
    QPushButton* quarantineRefreshButton() const { return quarantine_refresh_button_; }
    QPushButton* quarantineRestoreButton() const { return quarantine_restore_button_; }
    QPushButton* quarantineDeleteButton() const { return quarantine_delete_button_; }
    QString visibleQuarantinePageText() const;

    QLabel* trustedNoticeLabel() const { return trusted_notice_label_; }
    QWidget* trustedControlsBox() const { return trusted_controls_box_; }
    QString visibleTrustedPageText() const;

    // About and limits panel inspection
    QPushButton* openLicencesButton() const { return open_licences_button_; }
    QLabel* licenceStatusLabel() const { return licence_status_label_; }
    QString visibleAboutPageText() const;

    // Tray inspection
    QSystemTrayIcon* trayIcon() const { return tray_icon_; }
    QMenu* trayMenu() const { return tray_menu_; }
    QAction* trayStateAction() const { return tray_state_action_; }
    QAction* trayOpenAction() const { return tray_open_action_; }
    QAction* trayRefreshAction() const { return tray_refresh_action_; }
    QAction* trayQuitAction() const { return tray_quit_action_; }
    QString trayTooltipText() const;

public slots:
    // Shows the window from the tray or from behind other windows: the tray's "Open window" action,
    // a click on the tray icon, and a second launch of mie-ui (single_instance.hpp) all call this.
    void bringToFront();
    void refreshStatus();
    void refreshQuarantine();
    void refreshTrusted();
    void submitScan();
    void clearScanWorkspace();
    void quitProgram();

signals:
    void statusApplied();
    void scanApplied();
    void quarantineApplied();
    void quarantineActionApplied();
    void trustedApplied();
    void quitRequested();

protected:
    void closeEvent(QCloseEvent* event) override;

private slots:
    void onStatusFinished(const mie::ui::StatusReply& reply);
    void onScanFinished(const mie::ui::ScanReply& reply);
    void onQuarantineFinished(const mie::ui::QuarantineListReply& reply);
    void onQuarantineActionFinished(const mie::ui::QuarantineActionReply& reply);
    void onTrustedFinished(const mie::ui::ReservedOpReply& reply);
    void onQuarantineScannedFile();
    void onRestoreSelectedQuarantine();
    void onDeleteSelectedQuarantine();
    void onQuarantineSelectionChanged();
    void onChooseScanFile();
    void onFilePathDropped(const QString& path);
    void onScanPathTextChanged(const QString& text);
    void onOpenLicenceTexts();

private:
    void buildUi();
    QWidget* buildHeader();
    QWidget* buildInspectionCard();
    QWidget* buildResultsCard();
    QWidget* buildActivityCard();
    QWidget* buildSystemCard();
    QWidget* buildQuarantineCard();
    QWidget* buildTrustedCard();
    QWidget* buildAboutCard();
    void setupTray();
    void updateTrayText(const QString& text);
    void updateHeaderPills(const QString& engine_text,
                           const QString& engine_tone,
                           const QString& rules_text,
                           const QString& rules_tone);
    void updateSelectedFilePreview(const QString& raw_path);
    void appendSessionActivity(const QString& timestamp,
                               const QString& filename,
                               const QString& verdict,
                               const QString& score_text,
                               const QString& duration_text,
                               const QString& tone);
    void setScanInProgress(bool active, const QString& path = {});
    void clearStateDetails();
    void clearScanResult();
    bool tryStartSiblingService();
    void startBackgroundService();
    void loadWindowGeometry();
    void saveWindowGeometry() const;
    bool askConfirmation(const QString& title, const QString& prompt);
    QString selectedQuarantineId() const;

    MainWindowOptions options_;
    ServiceClient client_;
    QTimer refresh_timer_;
    bool explicit_quit_ = false;
    bool service_autostart_attempted_ = false;

    // Top application header widgets
    QLabel* header_version_pill_ = nullptr;
    QLabel* header_engine_pill_ = nullptr;
    QLabel* header_rules_pill_ = nullptr;
    QLabel* header_refresh_time_ = nullptr;
    QPushButton* state_start_service_button_ = nullptr;
    QPushButton* state_refresh_button_ = nullptr;

    // Service alert banner & Engine/System status card
    QLabel* state_notice_label_ = nullptr;
    QWidget* state_details_box_ = nullptr;
    QLabel* service_version_label_ = nullptr;
    QLabel* engine_state_label_ = nullptr;
    QLabel* folder_watching_label_ = nullptr;
    QLabel* rules_state_label_ = nullptr;
    QLabel* last_refresh_label_ = nullptr;

    // Inspection workspace card widgets
    DropZoneWidget* drop_zone_ = nullptr;
    QWidget* scan_controls_box_ = nullptr;
    QLineEdit* scan_path_edit_ = nullptr;
    QPushButton* scan_choose_button_ = nullptr;
    QPushButton* scan_submit_button_ = nullptr;
    QPushButton* scan_clear_button_ = nullptr;
    QFrame* selected_file_strip_ = nullptr;
    QLabel* selected_file_name_label_ = nullptr;
    QLabel* selected_file_meta_label_ = nullptr;
    QFrame* scan_progress_box_ = nullptr;
    QLabel* scan_progress_file_label_ = nullptr;
    QLabel* scan_progress_stage_label_ = nullptr;
    QProgressBar* scan_progress_bar_ = nullptr;
    QLabel* scan_notice_label_ = nullptr;

    // Inspection results card widgets
    QFrame* scan_empty_box_ = nullptr;
    QFrame* scan_result_box_ = nullptr;
    QLabel* scan_subject_label_ = nullptr;
    QLabel* scan_location_label_ = nullptr;
    QLabel* scan_size_label_ = nullptr;
    QLabel* scan_duration_label_ = nullptr;
    QLabel* scan_timestamp_label_ = nullptr;
    QLabel* scan_sha256_label_ = nullptr;
    QLabel* scan_state_label_ = nullptr;
    QLabel* scan_state_note_label_ = nullptr;
    QLabel* scan_reason_label_ = nullptr;
    QLabel* scan_verdict_label_ = nullptr;
    QLabel* scan_score_label_ = nullptr;
    QLabel* scan_engine_version_label_ = nullptr;
    QLabel* scan_profile_label_ = nullptr;
    QLabel* scan_rules_state_label_ = nullptr;
    QLabel* scan_findings_heading_label_ = nullptr;
    QLabel* scan_no_findings_label_ = nullptr;
    QTableWidget* scan_findings_table_ = nullptr;
    QPushButton* scan_quarantine_button_ = nullptr;
    QString last_scanned_path_;
    QString last_scanned_sha256_;
    QString last_scanned_verdict_;
    int last_scanned_score_ = 0;

    // Session activity card widgets
    WorkstationCard* activity_card_ = nullptr;
    QLabel* activity_empty_label_ = nullptr;
    QTableWidget* activity_table_ = nullptr;

    // Quarantine card widgets
    WorkstationCard* quarantine_card_ = nullptr;
    QWidget* quarantine_controls_box_ = nullptr;
    QPushButton* quarantine_refresh_button_ = nullptr;
    QPushButton* quarantine_restore_button_ = nullptr;
    QPushButton* quarantine_delete_button_ = nullptr;
    QTableWidget* quarantine_table_ = nullptr;
    QLabel* quarantine_notice_label_ = nullptr;

    // Trusted files card widgets
    QWidget* trusted_controls_box_ = nullptr;
    QPushButton* trusted_refresh_button_ = nullptr;
    QLabel* trusted_notice_label_ = nullptr;

    // About & limits card widgets
    QLabel* about_accounts_label_ = nullptr;
    QLabel* about_scope_label_ = nullptr;
    QLabel* about_preview_label_ = nullptr;
    QLabel* about_licence_label_ = nullptr;
    QPushButton* open_licences_button_ = nullptr;
    QLabel* licence_status_label_ = nullptr;

    // Tray icon and menu
    QSystemTrayIcon* tray_icon_ = nullptr;
    QMenu* tray_menu_ = nullptr;
    QAction* tray_state_action_ = nullptr;
    QAction* tray_open_action_ = nullptr;
    QAction* tray_refresh_action_ = nullptr;
    QAction* tray_quit_action_ = nullptr;
};

}  // namespace mie::ui
