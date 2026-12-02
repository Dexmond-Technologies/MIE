#include "main_window.hpp"

#include <utility>

#include <QAbstractItemView>
#include <QCoreApplication>
#include <QDateTime>
#include <QDesktopServices>
#include <QDir>
#include <QFileDialog>
#include <QGridLayout>
#include <QGuiApplication>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QMessageBox>
#include <QPoint>
#include <QScrollArea>
#include <QSettings>
#include <QSize>
#include <QStyle>
#include <QUrl>
#include <QVBoxLayout>

#include "arctic_theme.hpp"
#include "text_sanitize.hpp"
#include "ui_strings.hpp"

namespace mie::ui {

namespace {

QLabel* make_plain_label(const QString& text = {}, QWidget* parent = nullptr) {
    auto* label = new QLabel(text, parent);
    label->setTextFormat(Qt::PlainText);
    label->setOpenExternalLinks(false);
    label->setWordWrap(true);
    label->setTextInteractionFlags(Qt::TextSelectableByMouse);
    return label;
}

void set_widget_tone(QWidget* widget, const QString& tone) {
    if (widget == nullptr) {
        return;
    }
    widget->setProperty("tone", tone);
    widget->style()->unpolish(widget);
    widget->style()->polish(widget);
    widget->update();
}

QString rules_label_text(mie::RulesState state) {
    switch (state) {
        case mie::RulesState::On:
            return QString::fromUtf8(strings::kRulesOn);
        case mie::RulesState::Degraded:
            return QString::fromUtf8(strings::kRulesDegraded);
        case mie::RulesState::Off:
            return QString::fromUtf8(strings::kRulesOff);
    }
    return QString::fromUtf8(strings::kRulesOff);
}

QString rules_tone_for(mie::RulesState state) {
    switch (state) {
        case mie::RulesState::On:
            return QStringLiteral("ok");
        case mie::RulesState::Degraded:
            return QStringLiteral("warn");
        case mie::RulesState::Off:
            return QStringLiteral("danger");
    }
    return QStringLiteral("danger");
}

QString format_byte_size(std::uint64_t bytes) {
    if (bytes < 1024u) {
        return QString::number(bytes) + QStringLiteral(" B");
    }
    if (bytes < 1024u * 1024u) {
        return QString::number(static_cast<double>(bytes) / 1024.0, 'f', 1) +
               QStringLiteral(" KiB (") + QString::number(bytes) + QStringLiteral(" B)");
    }
    return QString::number(static_cast<double>(bytes) / (1024.0 * 1024.0), 'f', 2) +
           QStringLiteral(" MiB (") + QString::number(bytes) + QStringLiteral(" B)");
}

void append_if_visible(QStringList& lines, const QWidget* container, const QLabel* label) {
    if (label == nullptr) {
        return;
    }
    if (container != nullptr && container->isHidden()) {
        return;
    }
    if (!label->isHidden() && !label->text().isEmpty()) {
        lines.push_back(label->text());
    }
}

}  // namespace

MainWindow::MainWindow(MainWindowOptions options, QWidget* parent)
    : QMainWindow(parent),
      options_(std::move(options)),
      client_(options_.endpoint_override, options_.connect_fn) {
    setWindowTitle(QString::fromUtf8(strings::kProductName));
    setWindowIcon(make_program_icon());
    setMinimumSize(680, 540);
    resize(920, 720);
    setStyleSheet(arctic_stylesheet());

    buildUi();
    setupTray();
    loadWindowGeometry();

    connect(&client_, &ServiceClient::statusFinished,
            this, &MainWindow::onStatusFinished);
    connect(&client_, &ServiceClient::scanFinished,
            this, &MainWindow::onScanFinished);
    connect(&client_, &ServiceClient::quarantineListFinished,
            this, &MainWindow::onQuarantineFinished);
    connect(&client_, &ServiceClient::quarantineActionFinished,
            this, &MainWindow::onQuarantineActionFinished);
    connect(&client_, &ServiceClient::trustedListFinished,
            this, &MainWindow::onTrustedFinished);

    connect(&refresh_timer_, &QTimer::timeout, this, &MainWindow::refreshStatus);
    if (options_.refresh_interval_ms > 0) {
        refresh_timer_.start(options_.refresh_interval_ms);
    }

    if (options_.auto_initial_refresh) {
        refreshStatus();
    }
}

MainWindow::~MainWindow() {
    refresh_timer_.stop();
    if (tray_icon_ != nullptr) {
        tray_icon_->hide();
    }
    delete tray_menu_;
    tray_menu_ = nullptr;
}

void MainWindow::buildUi() {
    auto* root = new QWidget(this);
    root->setObjectName(QStringLiteral("arcticRoot"));
    auto* root_layout = new QVBoxLayout(root);
    root_layout->setContentsMargins(0, 0, 0, 0);
    root_layout->setSpacing(0);

    // 1. Fixed Top Header with thin Neon Cyan accent line
    root_layout->addWidget(buildHeader());

    // 2. Single-Page Scrollable Workspace (zero tabs, centered max-width column)
    auto* scroll = new QScrollArea(root);
    scroll->setObjectName(QStringLiteral("workspaceScroll"));
    scroll->setWidgetResizable(true);
    scroll->setFrameShape(QFrame::NoFrame);

    auto* scroll_host = new QWidget(scroll);
    scroll_host->setObjectName(QStringLiteral("workspaceContent"));
    auto* center_row = new QHBoxLayout(scroll_host);
    center_row->setContentsMargins(24, 18, 24, 20);
    center_row->setSpacing(0);
    center_row->setAlignment(Qt::AlignHCenter | Qt::AlignTop);

    auto* column = new QWidget(scroll_host);
    column->setMinimumWidth(620);
    column->setMaximumWidth(960);
    column->setSizePolicy(QSizePolicy::Expanding, QSizePolicy::Preferred);
    auto* col_layout = new QVBoxLayout(column);
    col_layout->setContentsMargins(0, 0, 0, 0);
    col_layout->setSpacing(14);

    // Inline Service Alert Banner (hidden when service is healthy)
    state_notice_label_ = make_plain_label(QString::fromUtf8(strings::kCheckingService), column);
    state_notice_label_->setObjectName(QStringLiteral("serviceNoticeBanner"));
    col_layout->addWidget(state_notice_label_);

    // Main Scanning Workspace + Progress + Results
    col_layout->addWidget(buildScanWorkspace());

    // Expandable Inline Sections (Quarantine, Trusted files, About & limits)
    quarantine_section_ = new CollapsibleSection(QString::fromUtf8(strings::kTabQuarantine), column);
    quarantine_section_->setBodyWidget(buildQuarantineBody());
    connect(quarantine_section_, &CollapsibleSection::expandedChanged, this, [this](bool expanded) {
        if (expanded) {
            refreshQuarantine();
        }
    });
    col_layout->addWidget(quarantine_section_);

    trusted_section_ = new CollapsibleSection(QString::fromUtf8(strings::kTabTrusted), column);
    trusted_section_->setBodyWidget(buildTrustedBody());
    connect(trusted_section_, &CollapsibleSection::expandedChanged, this, [this](bool expanded) {
        if (expanded) {
            refreshTrusted();
        }
    });
    col_layout->addWidget(trusted_section_);

    about_section_ = new CollapsibleSection(QString::fromUtf8(strings::kTabAbout), column);
    about_section_->setBodyWidget(buildAboutBody());
    col_layout->addWidget(about_section_);

    col_layout->addStretch(1);

    center_row->addWidget(column, 1);
    scroll->setWidget(scroll_host);
    root_layout->addWidget(scroll, 1);

    // 3. Fixed Compact Bottom Engine Status Bar
    root_layout->addWidget(buildStatusBar());

    setCentralWidget(root);
}

QWidget* MainWindow::buildHeader() {
    auto* header = new QFrame(this);
    header->setObjectName(QStringLiteral("arcticHeader"));
    header->setFixedHeight(56);

    auto* row = new QHBoxLayout(header);
    row->setContentsMargins(20, 8, 20, 8);
    row->setSpacing(10);

    // Left: Original Dexmond Logo + Brand + Small Version Identifier
    auto* logo = new QLabel(header);
    logo->setPixmap(make_dexmond_logo_pixmap(30));
    logo->setFixedSize(30, 30);

    auto* brand = new QLabel(QString::fromUtf8(strings::kHeaderBrand), header);
    brand->setObjectName(QStringLiteral("headerBrand"));
    brand->setTextFormat(Qt::PlainText);

    header_version_pill_ = new QLabel(QString::fromUtf8(strings::kHeaderVersionDefault), header);
    header_version_pill_->setObjectName(QStringLiteral("headerVersionPill"));
    header_version_pill_->setTextFormat(Qt::PlainText);
    header_version_pill_->setSizePolicy(QSizePolicy::Fixed, QSizePolicy::Fixed);

    row->addWidget(logo, 0, Qt::AlignVCenter);
    row->addWidget(brand, 0, Qt::AlignVCenter);
    row->addWidget(header_version_pill_, 0, Qt::AlignVCenter);
    row->addStretch(1);

    // Right: Engine Status Indicator + Rules Status + Compact Refresh
    header_engine_pill_ = new QLabel(QString::fromUtf8(strings::kHeaderEngineOffline), header);
    header_engine_pill_->setObjectName(QStringLiteral("headerStatusPill"));
    header_engine_pill_->setTextFormat(Qt::PlainText);
    header_engine_pill_->setSizePolicy(QSizePolicy::Fixed, QSizePolicy::Fixed);

    header_rules_pill_ = new QLabel(QString::fromUtf8(strings::kRulesOff), header);
    header_rules_pill_->setObjectName(QStringLiteral("headerStatusPill"));
    header_rules_pill_->setTextFormat(Qt::PlainText);
    header_rules_pill_->setSizePolicy(QSizePolicy::Fixed, QSizePolicy::Fixed);

    state_refresh_button_ = new QPushButton(QString::fromUtf8(strings::kButtonRefresh), header);
    state_refresh_button_->setObjectName(QStringLiteral("compactButton"));
    state_refresh_button_->setSizePolicy(QSizePolicy::Fixed, QSizePolicy::Fixed);
    state_refresh_button_->setCursor(Qt::PointingHandCursor);
    connect(state_refresh_button_, &QPushButton::clicked, this, &MainWindow::refreshStatus);

    row->addWidget(header_engine_pill_, 0, Qt::AlignVCenter);
    row->addWidget(header_rules_pill_, 0, Qt::AlignVCenter);
    row->addWidget(state_refresh_button_, 0, Qt::AlignVCenter);
    return header;
}

QWidget* MainWindow::buildScanWorkspace() {
    auto* container = new QWidget(this);
    auto* layout = new QVBoxLayout(container);
    layout->setContentsMargins(0, 4, 0, 0);
    layout->setSpacing(12);

    // Centered Hero Heading & Subtitle
    auto* hero_title = new QLabel(QString::fromUtf8(strings::kHeroTitle), container);
    hero_title->setObjectName(QStringLiteral("heroTitle"));
    hero_title->setTextFormat(Qt::PlainText);
    hero_title->setAlignment(Qt::AlignCenter);

    auto* hero_subtitle = new QLabel(QString::fromUtf8(strings::kHeroSubtitle), container);
    hero_subtitle->setObjectName(QStringLiteral("heroSubtitle"));
    hero_subtitle->setTextFormat(Qt::PlainText);
    hero_subtitle->setAlignment(Qt::AlignCenter);

    layout->addWidget(hero_title);
    layout->addWidget(hero_subtitle);

    // Prominent Path-Only Drag-and-Drop Zone
    drop_zone_ = new DropZoneWidget(QString::fromUtf8(strings::kDropPrimary),
                                    QString::fromUtf8(strings::kDropSecondary),
                                    container);
    connect(drop_zone_, &DropZoneWidget::filePathDropped, this, &MainWindow::onFilePathDropped);
    connect(drop_zone_, &DropZoneWidget::activated, this, &MainWindow::onChooseScanFile);
    layout->addWidget(drop_zone_);

    // Path Input + [ SELECT FILE ] + [ SCAN ]
    scan_controls_box_ = new QWidget(container);
    auto* action_row = new QHBoxLayout(scan_controls_box_);
    action_row->setContentsMargins(0, 0, 0, 0);
    action_row->setSpacing(8);

    scan_path_edit_ = new QLineEdit(scan_controls_box_);
    scan_path_edit_->setPlaceholderText(QString::fromUtf8(strings::kScanPathPlaceholder));
    connect(scan_path_edit_, &QLineEdit::returnPressed, this, &MainWindow::submitScan);

    scan_choose_button_ = new QPushButton(QString::fromUtf8(strings::kScanChooseButton), scan_controls_box_);
    scan_choose_button_->setObjectName(QStringLiteral("selectFileButton"));
    scan_choose_button_->setCursor(Qt::PointingHandCursor);
    connect(scan_choose_button_, &QPushButton::clicked, this, &MainWindow::onChooseScanFile);

    scan_submit_button_ = new QPushButton(QString::fromUtf8(strings::kScanSubmitButton), scan_controls_box_);
    scan_submit_button_->setObjectName(QStringLiteral("primaryScanButton"));
    scan_submit_button_->setCursor(Qt::PointingHandCursor);
    connect(scan_submit_button_, &QPushButton::clicked, this, &MainWindow::submitScan);

    action_row->addWidget(scan_path_edit_, 1);
    action_row->addWidget(scan_choose_button_);
    action_row->addWidget(scan_submit_button_);
    layout->addWidget(scan_controls_box_);

    // Inline Scan Progress Strip (visible during active scan)
    scan_progress_box_ = new QFrame(container);
    scan_progress_box_->setObjectName(QStringLiteral("progressStrip"));
    auto* prog_layout = new QVBoxLayout(scan_progress_box_);
    prog_layout->setContentsMargins(12, 8, 12, 10);
    prog_layout->setSpacing(5);

    auto* prog_text_row = new QHBoxLayout();
    scan_progress_file_label_ = make_plain_label({}, scan_progress_box_);
    scan_progress_file_label_->setObjectName(QStringLiteral("metaLabel"));
    scan_progress_stage_label_ = make_plain_label(QString::fromUtf8(strings::kScanProgressStage), scan_progress_box_);
    scan_progress_stage_label_->setObjectName(QStringLiteral("mutedText"));
    scan_progress_stage_label_->setAlignment(Qt::AlignRight | Qt::AlignVCenter);
    prog_text_row->addWidget(scan_progress_file_label_, 1);
    prog_text_row->addWidget(scan_progress_stage_label_);
    prog_layout->addLayout(prog_text_row);

    scan_progress_bar_ = new QProgressBar(scan_progress_box_);
    scan_progress_bar_->setObjectName(QStringLiteral("arcticProgress"));
    scan_progress_bar_->setRange(0, 0);  // indeterminate subtle neon cyan pulse
    scan_progress_bar_->setTextVisible(false);
    scan_progress_bar_->setFixedHeight(6);
    prog_layout->addWidget(scan_progress_bar_);

    scan_progress_box_->setVisible(false);
    layout->addWidget(scan_progress_box_);

    // Non-blocking Scan Notice Label
    scan_notice_label_ = make_plain_label({}, container);
    scan_notice_label_->setObjectName(QStringLiteral("inlineNotice"));
    scan_notice_label_->setVisible(false);
    layout->addWidget(scan_notice_label_);

    // Inline Scan Results Panel
    scan_result_box_ = new QFrame(container);
    scan_result_box_->setObjectName(QStringLiteral("resultPanel"));
    auto* result_layout = new QVBoxLayout(scan_result_box_);
    result_layout->setContentsMargins(16, 14, 16, 14);
    result_layout->setSpacing(10);

    // Result Header: Verdict Badge + Score + Quarantine Action
    auto* verdict_row = new QHBoxLayout();
    verdict_row->setSpacing(10);

    scan_verdict_label_ = make_plain_label({}, scan_result_box_);
    scan_verdict_label_->setObjectName(QStringLiteral("verdictBadge"));
    scan_verdict_label_->setWordWrap(false);

    scan_score_label_ = make_plain_label({}, scan_result_box_);
    scan_score_label_->setObjectName(QStringLiteral("sectionSubheading"));
    scan_score_label_->setWordWrap(false);

    scan_quarantine_button_ = new QPushButton(QString::fromUtf8(strings::kQuarantineAddButton), scan_result_box_);
    scan_quarantine_button_->setObjectName(QStringLiteral("dangerButton"));
    scan_quarantine_button_->setCursor(Qt::PointingHandCursor);
    connect(scan_quarantine_button_, &QPushButton::clicked, this, &MainWindow::onQuarantineScannedFile);
    scan_quarantine_button_->setVisible(false);

    verdict_row->addWidget(scan_verdict_label_);
    verdict_row->addWidget(scan_score_label_);
    verdict_row->addStretch(1);
    verdict_row->addWidget(scan_quarantine_button_);
    result_layout->addLayout(verdict_row);

    // Structured Technical Metadata Grid
    auto* meta_box = new QFrame(scan_result_box_);
    meta_box->setObjectName(QStringLiteral("metaGridBox"));
    auto* meta_grid = new QGridLayout(meta_box);
    meta_grid->setContentsMargins(12, 10, 12, 10);
    meta_grid->setHorizontalSpacing(18);
    meta_grid->setVerticalSpacing(5);

    scan_subject_label_ = make_plain_label({}, meta_box);
    scan_subject_label_->setObjectName(QStringLiteral("metaLabel"));
    scan_state_label_ = make_plain_label({}, meta_box);
    scan_state_label_->setObjectName(QStringLiteral("metaLabel"));
    scan_location_label_ = make_plain_label({}, meta_box);
    scan_location_label_->setObjectName(QStringLiteral("metaLabel"));
    scan_size_label_ = make_plain_label({}, meta_box);
    scan_size_label_->setObjectName(QStringLiteral("metaLabel"));
    scan_sha256_label_ = make_plain_label({}, meta_box);
    scan_sha256_label_->setObjectName(QStringLiteral("metaMono"));
    scan_timestamp_label_ = make_plain_label({}, meta_box);
    scan_timestamp_label_->setObjectName(QStringLiteral("metaLabel"));
    scan_engine_version_label_ = make_plain_label({}, meta_box);
    scan_engine_version_label_->setObjectName(QStringLiteral("mutedText"));
    scan_engine_version_label_->setWordWrap(false);
    scan_profile_label_ = make_plain_label({}, meta_box);
    scan_profile_label_->setObjectName(QStringLiteral("mutedText"));
    scan_profile_label_->setWordWrap(false);
    scan_rules_state_label_ = make_plain_label({}, meta_box);
    scan_rules_state_label_->setObjectName(QStringLiteral("mutedText"));
    scan_rules_state_label_->setWordWrap(false);

    meta_grid->addWidget(scan_subject_label_, 0, 0);
    meta_grid->addWidget(scan_state_label_, 0, 1);
    meta_grid->addWidget(scan_location_label_, 1, 0);
    meta_grid->addWidget(scan_size_label_, 1, 1);
    meta_grid->addWidget(scan_sha256_label_, 2, 0);
    meta_grid->addWidget(scan_timestamp_label_, 2, 1);

    auto* producer_row = new QHBoxLayout();
    producer_row->setContentsMargins(0, 4, 0, 0);
    producer_row->setSpacing(16);
    producer_row->addWidget(scan_engine_version_label_);
    producer_row->addWidget(scan_profile_label_);
    producer_row->addWidget(scan_rules_state_label_);
    producer_row->addStretch(1);
    meta_grid->addLayout(producer_row, 3, 0, 1, 2);
    meta_grid->setColumnStretch(0, 3);
    meta_grid->setColumnStretch(1, 2);
    result_layout->addWidget(meta_box);

    // Incomplete / Not-scanned reason notes
    scan_state_note_label_ = make_plain_label({}, scan_result_box_);
    scan_state_note_label_->setObjectName(QStringLiteral("serviceNoticeBanner"));
    scan_state_note_label_->setVisible(false);
    scan_reason_label_ = make_plain_label({}, scan_result_box_);
    scan_reason_label_->setObjectName(QStringLiteral("metaLabel"));
    scan_reason_label_->setVisible(false);
    result_layout->addWidget(scan_state_note_label_);
    result_layout->addWidget(scan_reason_label_);

    // Findings Table
    scan_findings_heading_label_ = make_plain_label(
        QString::fromUtf8(strings::kScanFindingsHeading), scan_result_box_);
    scan_findings_heading_label_->setObjectName(QStringLiteral("sectionSubheading"));
    scan_no_findings_label_ = make_plain_label(
        QString::fromUtf8(strings::kScanNoFindings), scan_result_box_);
    scan_no_findings_label_->setObjectName(QStringLiteral("mutedText"));

    scan_findings_table_ = new QTableWidget(0, 5, scan_result_box_);
    scan_findings_table_->setHorizontalHeaderLabels({
        QString::fromUtf8(strings::kFindingColCategory),
        QString::fromUtf8(strings::kFindingColFamily),
        QString::fromUtf8(strings::kFindingColWeight),
        QString::fromUtf8(strings::kFindingColFloor),
        QString::fromUtf8(strings::kFindingColDescription),
    });
    scan_findings_table_->setEditTriggers(QAbstractItemView::NoEditTriggers);
    scan_findings_table_->setSelectionBehavior(QAbstractItemView::SelectRows);
    scan_findings_table_->setAlternatingRowColors(true);
    scan_findings_table_->verticalHeader()->setVisible(false);
    scan_findings_table_->horizontalHeader()->setSectionResizeMode(0, QHeaderView::ResizeToContents);
    scan_findings_table_->horizontalHeader()->setSectionResizeMode(1, QHeaderView::ResizeToContents);
    scan_findings_table_->horizontalHeader()->setSectionResizeMode(2, QHeaderView::ResizeToContents);
    scan_findings_table_->horizontalHeader()->setSectionResizeMode(3, QHeaderView::ResizeToContents);
    scan_findings_table_->horizontalHeader()->setStretchLastSection(true);
    scan_findings_table_->setMinimumHeight(130);

    result_layout->addWidget(scan_findings_heading_label_);
    result_layout->addWidget(scan_no_findings_label_);
    result_layout->addWidget(scan_findings_table_);

    scan_result_box_->setVisible(false);
    layout->addWidget(scan_result_box_);
    return container;
}

QWidget* MainWindow::buildQuarantineBody() {
    auto* body = new QWidget(this);
    auto* layout = new QVBoxLayout(body);
    layout->setContentsMargins(0, 0, 0, 0);
    layout->setSpacing(8);

    quarantine_controls_box_ = new QWidget(body);
    auto* bar = new QHBoxLayout(quarantine_controls_box_);
    bar->setContentsMargins(0, 0, 0, 0);
    bar->setSpacing(8);

    quarantine_refresh_button_ =
        new QPushButton(QString::fromUtf8(strings::kQuarantineRefreshButton), quarantine_controls_box_);
    quarantine_refresh_button_->setObjectName(QStringLiteral("compactButton"));
    quarantine_refresh_button_->setCursor(Qt::PointingHandCursor);

    quarantine_restore_button_ =
        new QPushButton(QString::fromUtf8(strings::kQuarantineRestoreButton), quarantine_controls_box_);
    quarantine_restore_button_->setObjectName(QStringLiteral("compactButton"));
    quarantine_restore_button_->setCursor(Qt::PointingHandCursor);

    quarantine_delete_button_ =
        new QPushButton(QString::fromUtf8(strings::kQuarantineDeleteButton), quarantine_controls_box_);
    quarantine_delete_button_->setObjectName(QStringLiteral("dangerButton"));
    quarantine_delete_button_->setCursor(Qt::PointingHandCursor);

    connect(quarantine_refresh_button_, &QPushButton::clicked, this, &MainWindow::refreshQuarantine);
    connect(quarantine_restore_button_, &QPushButton::clicked, this, &MainWindow::onRestoreSelectedQuarantine);
    connect(quarantine_delete_button_, &QPushButton::clicked, this, &MainWindow::onDeleteSelectedQuarantine);

    bar->addWidget(quarantine_refresh_button_);
    bar->addWidget(quarantine_restore_button_);
    bar->addWidget(quarantine_delete_button_);
    bar->addStretch(1);
    quarantine_controls_box_->setVisible(false);
    layout->addWidget(quarantine_controls_box_);

    quarantine_notice_label_ = make_plain_label(QString::fromUtf8(strings::kCheckingService), body);
    quarantine_notice_label_->setObjectName(QStringLiteral("mutedText"));
    layout->addWidget(quarantine_notice_label_);

    quarantine_table_ = new QTableWidget(0, 6, body);
    quarantine_table_->setHorizontalHeaderLabels({
        QString::fromUtf8(strings::kQuarantineColId),
        QString::fromUtf8(strings::kQuarantineColPath),
        QString::fromUtf8(strings::kQuarantineColVerdict),
        QString::fromUtf8(strings::kQuarantineColScore),
        QString::fromUtf8(strings::kQuarantineColSha256),
        QString::fromUtf8(strings::kQuarantineColTime),
    });
    quarantine_table_->setEditTriggers(QAbstractItemView::NoEditTriggers);
    quarantine_table_->setSelectionBehavior(QAbstractItemView::SelectRows);
    quarantine_table_->setSelectionMode(QAbstractItemView::SingleSelection);
    quarantine_table_->setAlternatingRowColors(true);
    quarantine_table_->verticalHeader()->setVisible(false);
    quarantine_table_->horizontalHeader()->setSectionResizeMode(0, QHeaderView::ResizeToContents);
    quarantine_table_->horizontalHeader()->setSectionResizeMode(1, QHeaderView::Stretch);
    quarantine_table_->horizontalHeader()->setSectionResizeMode(2, QHeaderView::ResizeToContents);
    quarantine_table_->horizontalHeader()->setSectionResizeMode(3, QHeaderView::ResizeToContents);
    quarantine_table_->horizontalHeader()->setSectionResizeMode(5, QHeaderView::ResizeToContents);
    quarantine_table_->setMinimumHeight(130);
    quarantine_table_->setVisible(false);
    layout->addWidget(quarantine_table_);
    return body;
}

QWidget* MainWindow::buildTrustedBody() {
    auto* body = new QWidget(this);
    auto* layout = new QVBoxLayout(body);
    layout->setContentsMargins(0, 0, 0, 0);
    layout->setSpacing(8);

    trusted_controls_box_ = new QWidget(body);
    auto* bar = new QHBoxLayout(trusted_controls_box_);
    bar->setContentsMargins(0, 0, 0, 0);
    trusted_refresh_button_ =
        new QPushButton(QString::fromUtf8(strings::kTrustedRefreshButton), trusted_controls_box_);
    trusted_refresh_button_->setObjectName(QStringLiteral("compactButton"));
    trusted_refresh_button_->setCursor(Qt::PointingHandCursor);
    connect(trusted_refresh_button_, &QPushButton::clicked, this, &MainWindow::refreshTrusted);
    bar->addWidget(trusted_refresh_button_);
    bar->addStretch(1);
    trusted_controls_box_->setVisible(false);
    layout->addWidget(trusted_controls_box_);

    trusted_notice_label_ = make_plain_label(QString::fromUtf8(strings::kCheckingService), body);
    trusted_notice_label_->setObjectName(QStringLiteral("mutedText"));
    layout->addWidget(trusted_notice_label_);
    return body;
}

QWidget* MainWindow::buildAboutBody() {
    auto* body = new QWidget(this);
    auto* layout = new QVBoxLayout(body);
    layout->setContentsMargins(0, 0, 0, 0);
    layout->setSpacing(6);

    about_heading_label_ = make_plain_label(QString::fromUtf8(strings::kAboutHeading), body);
    about_heading_label_->setObjectName(QStringLiteral("sectionSubheading"));
    about_accounts_label_ = make_plain_label(QString::fromUtf8(strings::kAboutAccountsSentence), body);
    about_accounts_label_->setObjectName(QStringLiteral("metaLabel"));
    about_malware_label_ = make_plain_label(QString::fromUtf8(strings::kAboutMalwareSentence), body);
    about_malware_label_->setObjectName(QStringLiteral("metaLabel"));

    layout->addWidget(about_heading_label_);
    layout->addWidget(about_accounts_label_);
    layout->addWidget(about_malware_label_);

#if defined(__linux__)
    about_linux_label_ = make_plain_label(QString::fromUtf8(strings::kAboutLinuxSentence), body);
    about_linux_label_->setObjectName(QStringLiteral("metaLabel"));
    layout->addWidget(about_linux_label_);
#endif

    about_licence_label_ = make_plain_label(QString::fromUtf8(strings::kAboutLicenceNote), body);
    about_licence_label_->setObjectName(QStringLiteral("mutedText"));
    layout->addWidget(about_licence_label_);

    auto* btn_row = new QHBoxLayout();
    btn_row->setContentsMargins(0, 4, 0, 0);
    open_licences_button_ =
        new QPushButton(QString::fromUtf8(strings::kAboutOpenLicencesButton), body);
    open_licences_button_->setObjectName(QStringLiteral("compactButton"));
    open_licences_button_->setCursor(Qt::PointingHandCursor);
    connect(open_licences_button_, &QPushButton::clicked, this, &MainWindow::onOpenLicenceTexts);
    btn_row->addWidget(open_licences_button_);
    btn_row->addStretch(1);
    layout->addLayout(btn_row);

    licence_status_label_ = make_plain_label({}, body);
    licence_status_label_->setObjectName(QStringLiteral("mutedText"));
    licence_status_label_->setVisible(false);
    layout->addWidget(licence_status_label_);
    return body;
}

QWidget* MainWindow::buildStatusBar() {
    auto* bar = new QFrame(this);
    bar->setObjectName(QStringLiteral("arcticStatusBar"));
    bar->setFixedHeight(32);

    auto* outer = new QHBoxLayout(bar);
    outer->setContentsMargins(18, 0, 18, 0);
    outer->setSpacing(0);

    state_details_box_ = new QWidget(bar);
    auto* row = new QHBoxLayout(state_details_box_);
    row->setContentsMargins(0, 0, 0, 0);
    row->setSpacing(10);

    auto make_div = [this]() {
        auto* div = new QLabel(QStringLiteral("|"), state_details_box_);
        div->setObjectName(QStringLiteral("statusDivider"));
        div->setTextFormat(Qt::PlainText);
        return div;
    };

    engine_state_label_ = make_plain_label({}, state_details_box_);
    engine_state_label_->setObjectName(QStringLiteral("statusItem"));
    engine_state_label_->setWordWrap(false);

    rules_state_label_ = make_plain_label({}, state_details_box_);
    rules_state_label_->setObjectName(QStringLiteral("statusItem"));
    rules_state_label_->setWordWrap(false);

    folder_watching_label_ = make_plain_label({}, state_details_box_);
    folder_watching_label_->setObjectName(QStringLiteral("statusItem"));
    folder_watching_label_->setWordWrap(false);

    service_version_label_ = make_plain_label({}, state_details_box_);
    service_version_label_->setObjectName(QStringLiteral("statusItem"));
    service_version_label_->setWordWrap(false);

    row->addWidget(engine_state_label_);
    row->addWidget(make_div());
    row->addWidget(rules_state_label_);
    row->addWidget(make_div());
    row->addWidget(folder_watching_label_);
    row->addStretch(1);
    row->addWidget(service_version_label_);

    state_details_box_->setVisible(false);
    outer->addWidget(state_details_box_, 1);
    return bar;
}

void MainWindow::setQuarantineExpanded(bool expanded) {
    if (quarantine_section_ != nullptr) {
        if (expanded && quarantine_section_->isExpanded()) {
            refreshQuarantine();
        } else {
            quarantine_section_->setExpanded(expanded);
        }
    }
}

void MainWindow::setTrustedExpanded(bool expanded) {
    if (trusted_section_ != nullptr) {
        if (expanded && trusted_section_->isExpanded()) {
            refreshTrusted();
        } else {
            trusted_section_->setExpanded(expanded);
        }
    }
}

void MainWindow::setAboutExpanded(bool expanded) {
    if (about_section_ != nullptr) {
        about_section_->setExpanded(expanded);
    }
}

void MainWindow::setupTray() {
    const bool tray_available =
        options_.tray_available_override.has_value()
            ? *options_.tray_available_override
            : QSystemTrayIcon::isSystemTrayAvailable();
    if (!tray_available) {
        return;
    }

    tray_menu_ = new QMenu();
    tray_state_action_ = tray_menu_->addAction(QString::fromUtf8(strings::kTrayChecking));
    tray_state_action_->setEnabled(false);
    tray_menu_->addSeparator();

    tray_open_action_ = tray_menu_->addAction(QString::fromUtf8(strings::kTrayMenuOpen));
    connect(tray_open_action_, &QAction::triggered, this, [this]() {
        show();
        raise();
        activateWindow();
    });

    tray_refresh_action_ = tray_menu_->addAction(QString::fromUtf8(strings::kTrayMenuRefresh));
    connect(tray_refresh_action_, &QAction::triggered, this, &MainWindow::refreshStatus);

    tray_quit_action_ = tray_menu_->addAction(QString::fromUtf8(strings::kTrayMenuQuit));
    connect(tray_quit_action_, &QAction::triggered, this, &MainWindow::quitProgram);

    tray_icon_ = new QSystemTrayIcon(make_program_icon(), this);
    tray_icon_->setContextMenu(tray_menu_);
    updateTrayText(QString::fromUtf8(strings::kTrayChecking));
    if (QSystemTrayIcon::isSystemTrayAvailable()) {
        tray_icon_->show();
    }
}

void MainWindow::updateTrayText(const QString& text) {
    if (tray_icon_ != nullptr) {
        tray_icon_->setToolTip(text);
    }
    if (tray_state_action_ != nullptr) {
        tray_state_action_->setText(text);
    }
}

void MainWindow::updateHeaderPills(const QString& version_text,
                                   const QString& engine_text,
                                   const QString& engine_tone,
                                   const QString& rules_text,
                                   const QString& rules_tone) {
    if (header_version_pill_ != nullptr) {
        header_version_pill_->setText(version_text);
    }
    if (header_engine_pill_ != nullptr) {
        header_engine_pill_->setText(engine_text);
        set_widget_tone(header_engine_pill_, engine_tone);
    }
    if (header_rules_pill_ != nullptr) {
        header_rules_pill_->setText(rules_text);
        set_widget_tone(header_rules_pill_, rules_tone);
    }
}

QString MainWindow::trayTooltipText() const {
    return tray_icon_ != nullptr ? tray_icon_->toolTip() : QString{};
}

void MainWindow::setScanInProgress(bool active, const QString& path) {
    if (scan_submit_button_ != nullptr) {
        scan_submit_button_->setEnabled(!active);
    }
    if (scan_progress_box_ != nullptr) {
        if (active) {
            scan_progress_file_label_->setText(sanitize_external_text(path.toStdString()));
            scan_progress_stage_label_->setText(QString::fromUtf8(strings::kScanProgressStage));
        }
        scan_progress_box_->setVisible(active);
    }
}

void MainWindow::clearStateDetails() {
    service_version_label_->clear();
    engine_state_label_->clear();
    folder_watching_label_->clear();
    rules_state_label_->clear();
    state_details_box_->setVisible(false);
}

void MainWindow::clearScanResult() {
    scan_subject_label_->clear();
    scan_location_label_->clear();
    scan_size_label_->clear();
    scan_timestamp_label_->clear();
    scan_sha256_label_->clear();
    scan_state_label_->clear();
    scan_state_note_label_->clear();
    scan_reason_label_->clear();
    scan_verdict_label_->clear();
    scan_score_label_->clear();
    scan_engine_version_label_->clear();
    scan_profile_label_->clear();
    scan_rules_state_label_->clear();
    scan_findings_table_->setRowCount(0);
    last_scanned_path_.clear();
    last_scanned_sha256_.clear();
    last_scanned_verdict_.clear();
    last_scanned_score_ = 0;
    if (scan_quarantine_button_ != nullptr) {
        scan_quarantine_button_->setVisible(false);
    }
    scan_result_box_->setVisible(false);
}

void MainWindow::refreshStatus() {
    client_.requestStatus();
}

void MainWindow::refreshQuarantine() {
    client_.requestQuarantineList();
}

void MainWindow::refreshTrusted() {
    client_.requestTrustedList();
}

void MainWindow::submitScan() {
    const QString path = scan_path_edit_->text();
    clearScanResult();
    if (path.isEmpty()) {
        setScanInProgress(false);
        scan_notice_label_->setText(QString::fromUtf8(strings::kScanEmptyPath));
        scan_notice_label_->setVisible(true);
        return;
    }
    setScanInProgress(true, path);
    scan_notice_label_->setText(QString::fromUtf8(strings::kScanWaiting));
    scan_notice_label_->setVisible(true);
    client_.requestScan(path);
}

void MainWindow::quitProgram() {
    explicit_quit_ = true;
    saveWindowGeometry();
    refresh_timer_.stop();
    if (tray_icon_ != nullptr) {
        tray_icon_->hide();
    }
    emit quitRequested();
    QCoreApplication::quit();
}

void MainWindow::closeEvent(QCloseEvent* event) {
    saveWindowGeometry();
    if (explicit_quit_ || tray_icon_ == nullptr) {
        explicit_quit_ = true;
        refresh_timer_.stop();
        emit quitRequested();
        event->accept();
        QCoreApplication::quit();
        return;
    }
    hide();
    event->ignore();
}

void MainWindow::onStatusFinished(const StatusReply& reply) {
    switch (reply.channel) {
        case ChannelState::ServiceNotRunning: {
            clearStateDetails();
            state_notice_label_->setText(QString::fromUtf8(strings::kServiceNotRunning));
            state_notice_label_->setVisible(true);
            updateHeaderPills(QString::fromUtf8(strings::kHeaderVersionDefault),
                              QString::fromUtf8(strings::kHeaderEngineOffline),
                              QStringLiteral("danger"),
                              QString::fromUtf8(strings::kRulesOff),
                              QStringLiteral("danger"));
            updateTrayText(QString::fromUtf8(strings::kTrayServiceNotRunning));
            emit statusApplied();
            return;
        }
        case ChannelState::HeldByOtherAccount: {
            clearStateDetails();
            state_notice_label_->setText(QString::fromUtf8(strings::kHeldByOtherAccount));
            state_notice_label_->setVisible(true);
            updateHeaderPills(QString::fromUtf8(strings::kHeaderVersionDefault),
                              QString::fromUtf8(strings::kHeaderEngineOffline),
                              QStringLiteral("danger"),
                              QString::fromUtf8(strings::kRulesOff),
                              QStringLiteral("danger"));
            updateTrayText(QString::fromUtf8(strings::kHeldByOtherAccount));
            emit statusApplied();
            return;
        }
        case ChannelState::BadServiceAnswer: {
            clearStateDetails();
            state_notice_label_->setText(QString::fromUtf8(strings::kBadServiceAnswer));
            state_notice_label_->setVisible(true);
            updateHeaderPills(QString::fromUtf8(strings::kHeaderVersionDefault),
                              QString::fromUtf8(strings::kHeaderEngineOffline),
                              QStringLiteral("warn"),
                              QString::fromUtf8(strings::kRulesOff),
                              QStringLiteral("warn"));
            updateTrayText(QString::fromUtf8(strings::kTrayBadAnswer));
            emit statusApplied();
            return;
        }
        case ChannelState::Ok:
            break;
    }

    const QString version_val = sanitize_external_text(reply.status.version);
    const QString engine_val = sanitize_external_text(reply.status.engine);
    const QString version_text =
        QString::fromUtf8(strings::kLabelServiceVersionPrefix) + version_val;
    const QString engine_text =
        QString::fromUtf8(strings::kLabelEngineStatePrefix) + engine_val;
    const QString watching_text = QString::fromUtf8(
        reply.status.monitoring ? strings::kFolderWatchingOn : strings::kFolderWatchingOff);
    const QString rules_text = rules_label_text(reply.status.rules);

    service_version_label_->setText(version_text);
    engine_state_label_->setText(engine_text);
    folder_watching_label_->setText(watching_text);
    rules_state_label_->setText(rules_text);
    state_details_box_->setVisible(true);

    QString engine_tone = QStringLiteral("warn");
    if (reply.status.engine == "ready") {
        engine_tone = QStringLiteral("ok");
    } else if (reply.status.engine == "absent") {
        engine_tone = QStringLiteral("danger");
    }
    updateHeaderPills(version_val.isEmpty() ? QString::fromUtf8(strings::kHeaderVersionDefault) : version_val,
                      QStringLiteral("Engine: ") + engine_val,
                      engine_tone,
                      rules_text,
                      rules_tone_for(reply.status.rules));

    if (reply.status.engine == "absent") {
        state_notice_label_->setText(QString::fromUtf8(strings::kEngineAbsentNotice));
        state_notice_label_->setVisible(true);
    } else {
        state_notice_label_->clear();
        state_notice_label_->setVisible(false);
    }

    const QString tray_text = QString::fromUtf8(strings::kTrayPrefix) + engine_text +
                              QString::fromUtf8(strings::kTrayJoiner) + watching_text +
                              QString::fromUtf8(strings::kTrayJoiner) + rules_text;
    updateTrayText(tray_text);
    emit statusApplied();
}

void MainWindow::onScanFinished(const ScanReply& reply) {
    setScanInProgress(false);
    clearScanResult();

    switch (reply.kind) {
        case ScanReplyKind::NotAvailableInBuild:
            scan_notice_label_->setText(QString::fromUtf8(strings::kNotAvailableInBuild));
            scan_notice_label_->setVisible(true);
            emit scanApplied();
            return;
        case ScanReplyKind::ServiceNotRunning:
            scan_notice_label_->setText(QString::fromUtf8(strings::kServiceNotRunning));
            scan_notice_label_->setVisible(true);
            emit scanApplied();
            return;
        case ScanReplyKind::HeldByOtherAccount:
            scan_notice_label_->setText(QString::fromUtf8(strings::kHeldByOtherAccount));
            scan_notice_label_->setVisible(true);
            emit scanApplied();
            return;
        case ScanReplyKind::BadServiceAnswer:
            scan_notice_label_->setText(QString::fromUtf8(strings::kBadServiceAnswer));
            scan_notice_label_->setVisible(true);
            emit scanApplied();
            return;
        case ScanReplyKind::Result:
            break;
    }

    scan_notice_label_->clear();
    scan_notice_label_->setVisible(false);

    const mie::ScanResult& r = reply.result;
    const QString submitted_path = scan_path_edit_->text().trimmed();
    scan_subject_label_->setText(
        QString::fromUtf8(strings::kScanSubjectPrefix) +
        sanitize_external_text(r.subject.display_name));
    scan_location_label_->setText(
        QString::fromUtf8(strings::kScanLocationPrefix) +
        sanitize_external_text(submitted_path.toStdString()));
    scan_location_label_->setVisible(!submitted_path.isEmpty());
    scan_size_label_->setText(
        QString::fromUtf8(strings::kScanSizePrefix) + format_byte_size(r.size));
    scan_size_label_->setVisible(r.state != mie::ScanState::NotScanned);
    scan_timestamp_label_->setText(
        QString::fromUtf8(strings::kScanTimestampPrefix) +
        QDateTime::currentDateTimeUtc().toString(Qt::ISODate));
    scan_sha256_label_->setText(
        QString::fromUtf8(strings::kScanSha256Prefix) +
        sanitize_external_text(r.subject.sha256));
    scan_sha256_label_->setVisible(!r.subject.sha256.empty());

    scan_state_label_->setText(
        QString::fromUtf8(strings::kScanStatePrefix) +
        QString::fromUtf8(mie::to_string(r.state)));

    QString panel_tone = QStringLiteral("error");
    if (r.state == mie::ScanState::Scanned) {
        scan_state_note_label_->setVisible(false);
        scan_reason_label_->setVisible(false);

        const QString verdict_val =
            r.verdict.empty() ? QString::fromUtf8(strings::kScanNoVerdict)
                              : sanitize_external_text(r.verdict);
        scan_verdict_label_->setText(
            QString::fromUtf8(strings::kScanVerdictPrefix) + verdict_val);
        scan_verdict_label_->setVisible(true);

        scan_score_label_->setText(
            QString::fromUtf8(strings::kScanScorePrefix) + QString::number(r.score));
        scan_score_label_->setVisible(true);

        if (r.verdict == "CLEAN") {
            panel_tone = QStringLiteral("clean");
        } else if (verdict_val.startsWith(QStringLiteral("MALICIOUS"), Qt::CaseInsensitive)) {
            panel_tone = QStringLiteral("malicious");
        } else if (verdict_val.startsWith(QStringLiteral("SUSPICIOUS"), Qt::CaseInsensitive)) {
            panel_tone = QStringLiteral("suspicious");
        }
    } else if (r.state == mie::ScanState::NotFullyScanned) {
        scan_state_note_label_->setText(QString::fromUtf8(strings::kScanStateNotFullyNote));
        scan_state_note_label_->setVisible(true);

        scan_reason_label_->setText(
            QString::fromUtf8(strings::kScanReasonPrefix) + sanitize_external_text(r.reason));
        scan_reason_label_->setVisible(true);

        // A not_fully_scanned result is NEVER shown as clean.
        QString verdict_val = sanitize_external_text(r.verdict);
        if (r.verdict.empty() || verdict_val.contains(QStringLiteral("clean"), Qt::CaseInsensitive)) {
            verdict_val = QString::fromUtf8(strings::kScanNoVerdict);
        }
        scan_verdict_label_->setText(
            QString::fromUtf8(strings::kScanVerdictPrefix) + verdict_val);
        scan_verdict_label_->setVisible(true);

        scan_score_label_->setText(
            QString::fromUtf8(strings::kScanScorePrefix) + QString::number(r.score));
        scan_score_label_->setVisible(true);

        panel_tone = verdict_val.startsWith(QStringLiteral("MALICIOUS"), Qt::CaseInsensitive)
                         ? QStringLiteral("malicious")
                         : QStringLiteral("suspicious");
    } else {
        // ScanState::NotScanned: never clean, no score, no verdict, no findings.
        scan_state_note_label_->setText(QString::fromUtf8(strings::kScanStateNotScannedNote));
        scan_state_note_label_->setVisible(true);

        scan_reason_label_->setText(
            QString::fromUtf8(strings::kScanReasonPrefix) + sanitize_external_text(r.reason));
        scan_reason_label_->setVisible(true);

        scan_verdict_label_->setVisible(false);
        scan_score_label_->setVisible(false);
        panel_tone = QStringLiteral("error");
    }

    set_widget_tone(scan_result_box_, panel_tone);
    set_widget_tone(scan_verdict_label_, panel_tone);

    // Producer fields required on every shown result.
    scan_engine_version_label_->setText(
        QString::fromUtf8(strings::kScanEngineVersionPrefix) +
        sanitize_external_text(r.engine_version));
    scan_profile_label_->setText(
        QString::fromUtf8(strings::kScanProfilePrefix) +
        sanitize_external_text(r.profile));
    scan_rules_state_label_->setText(
        QString::fromUtf8(strings::kScanRulesStatePrefix) +
        QString::fromUtf8(mie::to_string(r.rules_state)));

    if (r.state == mie::ScanState::NotScanned) {
        scan_findings_heading_label_->setVisible(false);
        scan_no_findings_label_->setVisible(false);
        scan_findings_table_->setVisible(false);
    } else if (r.findings.empty()) {
        scan_findings_heading_label_->setVisible(true);
        scan_no_findings_label_->setVisible(true);
        scan_findings_table_->setVisible(false);
    } else {
        scan_findings_heading_label_->setVisible(true);
        scan_no_findings_label_->setVisible(false);
        scan_findings_table_->setRowCount(static_cast<int>(r.findings.size()));
        for (std::size_t i = 0; i < r.findings.size(); ++i) {
            const mie::Finding& f = r.findings[i];
            const int row = static_cast<int>(i);
            scan_findings_table_->setItem(
                row, 0, new QTableWidgetItem(sanitize_external_text(f.category)));
            scan_findings_table_->setItem(
                row, 1, new QTableWidgetItem(sanitize_external_text(f.family)));
            scan_findings_table_->setItem(
                row, 2, new QTableWidgetItem(QString::number(f.weight)));
            scan_findings_table_->setItem(
                row, 3, new QTableWidgetItem(QString::fromUtf8(
                            f.floor ? strings::kFloorYes : strings::kFloorNo)));
            scan_findings_table_->setItem(
                row, 4, new QTableWidgetItem(sanitize_external_text(f.description)));
        }
        scan_findings_table_->setVisible(true);
    }

    last_scanned_path_ = submitted_path;
    last_scanned_sha256_ = QString::fromStdString(r.subject.sha256);
    last_scanned_verdict_ = QString::fromStdString(r.verdict);
    last_scanned_score_ = r.score;
    const bool can_quarantine =
        !last_scanned_path_.isEmpty() && !last_scanned_sha256_.isEmpty() &&
        (r.state == mie::ScanState::Scanned || r.state == mie::ScanState::NotFullyScanned);
    scan_quarantine_button_->setVisible(can_quarantine);

    scan_result_box_->setVisible(true);
    emit scanApplied();
}

bool MainWindow::askConfirmation(const QString& title, const QString& prompt) {
    if (options_.confirm_fn) {
        return options_.confirm_fn(title, prompt);
    }
    return QMessageBox::question(this, title, prompt, QMessageBox::Yes | QMessageBox::No, QMessageBox::No) ==
           QMessageBox::Yes;
}

QString MainWindow::selectedQuarantineId() const {
    if (quarantine_table_ == nullptr) {
        return {};
    }
    const int row = quarantine_table_->currentRow();
    if (row < 0 || row >= quarantine_table_->rowCount()) {
        return {};
    }
    const QTableWidgetItem* id_item = quarantine_table_->item(row, 0);
    return id_item != nullptr ? id_item->text() : QString{};
}

void MainWindow::onQuarantineScannedFile() {
    if (last_scanned_path_.isEmpty() || last_scanned_sha256_.isEmpty()) {
        return;
    }
    if (!askConfirmation(QString::fromUtf8(strings::kQuarantineConfirmTitle),
                         QString::fromUtf8(strings::kQuarantineConfirmAdd))) {
        return;
    }
    client_.requestQuarantineAdd(last_scanned_path_, last_scanned_sha256_, last_scanned_verdict_, last_scanned_score_);
}

void MainWindow::onRestoreSelectedQuarantine() {
    const QString id = selectedQuarantineId();
    if (id.isEmpty()) {
        return;
    }
    if (!askConfirmation(QString::fromUtf8(strings::kQuarantineConfirmTitle),
                         QString::fromUtf8(strings::kQuarantineConfirmRestore))) {
        return;
    }
    client_.requestQuarantineRestore(id);
}

void MainWindow::onDeleteSelectedQuarantine() {
    const QString id = selectedQuarantineId();
    if (id.isEmpty()) {
        return;
    }
    if (!askConfirmation(QString::fromUtf8(strings::kQuarantineConfirmTitle),
                         QString::fromUtf8(strings::kQuarantineConfirmDelete))) {
        return;
    }
    client_.requestQuarantineDelete(id);
}

void MainWindow::onQuarantineFinished(const QuarantineListReply& reply) {
    quarantine_table_->setRowCount(0);
    switch (reply.kind) {
        case QuarantineListReplyKind::Items: {
            quarantine_controls_box_->setVisible(true);
            quarantine_section_->setBadgeText(QString::number(reply.items.size()));
            if (reply.items.empty()) {
                quarantine_table_->setVisible(false);
                quarantine_notice_label_->setText(QString::fromUtf8(strings::kQuarantineEmpty));
                quarantine_notice_label_->setVisible(true);
            } else {
                quarantine_notice_label_->clear();
                quarantine_notice_label_->setVisible(false);
                quarantine_table_->setRowCount(static_cast<int>(reply.items.size()));
                for (std::size_t i = 0; i < reply.items.size(); ++i) {
                    const QuarantineItemData& item = reply.items[i];
                    const int row = static_cast<int>(i);
                    quarantine_table_->setItem(row, 0, new QTableWidgetItem(sanitize_external_text(item.id)));
                    quarantine_table_->setItem(row, 1, new QTableWidgetItem(sanitize_external_text(item.original_path)));
                    quarantine_table_->setItem(row, 2, new QTableWidgetItem(sanitize_external_text(item.verdict)));
                    quarantine_table_->setItem(row, 3, new QTableWidgetItem(QString::number(item.score)));
                    quarantine_table_->setItem(row, 4, new QTableWidgetItem(sanitize_external_text(item.sha256)));
                    quarantine_table_->setItem(row, 5, new QTableWidgetItem(sanitize_external_text(item.quarantined_at)));
                }
                quarantine_table_->setVisible(true);
            }
            emit quarantineApplied();
            return;
        }
        case QuarantineListReplyKind::Refused:
            quarantine_controls_box_->setVisible(true);
            quarantine_table_->setVisible(false);
            quarantine_notice_label_->setText(
                QString::fromUtf8(strings::kQuarantineRefusedPrefix) + sanitize_external_text(reply.detail));
            quarantine_notice_label_->setVisible(true);
            emit quarantineApplied();
            return;
        case QuarantineListReplyKind::NotAvailableInBuild:
            quarantine_controls_box_->setVisible(false);
            quarantine_table_->setVisible(false);
            quarantine_notice_label_->setText(QString::fromUtf8(strings::kNotAvailableInBuild));
            break;
        case QuarantineListReplyKind::ServiceNotRunning:
            quarantine_controls_box_->setVisible(false);
            quarantine_table_->setVisible(false);
            quarantine_notice_label_->setText(QString::fromUtf8(strings::kServiceNotRunning));
            break;
        case QuarantineListReplyKind::HeldByOtherAccount:
            quarantine_controls_box_->setVisible(false);
            quarantine_table_->setVisible(false);
            quarantine_notice_label_->setText(QString::fromUtf8(strings::kHeldByOtherAccount));
            break;
        case QuarantineListReplyKind::BadServiceAnswer:
            quarantine_controls_box_->setVisible(false);
            quarantine_table_->setVisible(false);
            quarantine_notice_label_->setText(QString::fromUtf8(strings::kBadServiceAnswer));
            break;
    }
    quarantine_notice_label_->setVisible(true);
    emit quarantineApplied();
}

void MainWindow::onQuarantineActionFinished(const QuarantineActionReply& reply) {
    QLabel* target = (reply.action == QuarantineActionKind::Add) ? scan_notice_label_ : quarantine_notice_label_;
    switch (reply.kind) {
        case QuarantineActionReplyKind::Ok:
            if (reply.action == QuarantineActionKind::Add) {
                target->setText(QString::fromUtf8(strings::kQuarantineAddedPrefix) +
                                sanitize_external_text(reply.detail));
                scan_quarantine_button_->setVisible(false);
            } else if (reply.action == QuarantineActionKind::Restore) {
                target->setText(QString::fromUtf8(strings::kQuarantineRestoredPrefix) +
                                sanitize_external_text(reply.detail));
            } else {
                target->setText(QString::fromUtf8(strings::kQuarantineDeleted));
            }
            target->setVisible(true);
            client_.requestQuarantineList();
            break;
        case QuarantineActionReplyKind::Refused:
            target->setText(QString::fromUtf8(strings::kQuarantineRefusedPrefix) +
                            sanitize_external_text(reply.detail));
            target->setVisible(true);
            break;
        case QuarantineActionReplyKind::NotAvailableInBuild:
            target->setText(QString::fromUtf8(strings::kNotAvailableInBuild));
            target->setVisible(true);
            break;
        case QuarantineActionReplyKind::ServiceNotRunning:
            target->setText(QString::fromUtf8(strings::kServiceNotRunning));
            target->setVisible(true);
            break;
        case QuarantineActionReplyKind::HeldByOtherAccount:
            target->setText(QString::fromUtf8(strings::kHeldByOtherAccount));
            target->setVisible(true);
            break;
        case QuarantineActionReplyKind::BadServiceAnswer:
            target->setText(QString::fromUtf8(strings::kBadServiceAnswer));
            target->setVisible(true);
            break;
    }
    emit quarantineActionApplied();
}

void MainWindow::onTrustedFinished(const ReservedOpReply& reply) {
    // When unknown_op is returned, the section says "Not available in this build." and nothing else.
    trusted_controls_box_->setVisible(false);
    switch (reply.kind) {
        case ReservedOpReplyKind::NotAvailableInBuild:
            trusted_notice_label_->setText(QString::fromUtf8(strings::kNotAvailableInBuild));
            break;
        case ReservedOpReplyKind::ServiceNotRunning:
            trusted_notice_label_->setText(QString::fromUtf8(strings::kServiceNotRunning));
            break;
        case ReservedOpReplyKind::HeldByOtherAccount:
            trusted_notice_label_->setText(QString::fromUtf8(strings::kHeldByOtherAccount));
            break;
        case ReservedOpReplyKind::BadServiceAnswer:
            trusted_notice_label_->setText(QString::fromUtf8(strings::kBadServiceAnswer));
            break;
    }
    trusted_notice_label_->setVisible(true);
    emit trustedApplied();
}

void MainWindow::onChooseScanFile() {
    const QString chosen = QFileDialog::getOpenFileName(
        this,
        QString::fromUtf8(strings::kScanDialogTitle),
        QString{},
        QString{},
        nullptr,
        QFileDialog::DontUseNativeDialog | QFileDialog::DontResolveSymlinks | QFileDialog::ReadOnly);
    if (!chosen.isEmpty()) {
        scan_path_edit_->setText(chosen);
    }
}

void MainWindow::onFilePathDropped(const QString& path) {
    // Path text ONLY: never open, stat, or read the dropped file (T-5).
    scan_path_edit_->setText(QDir::toNativeSeparators(path));
}

void MainWindow::onOpenLicenceTexts() {
    QString candidate = options_.licence_dir_override;
    if (candidate.isEmpty()) {
        const QString app_dir = QCoreApplication::applicationDirPath();
        const QString uk_dir = QDir(app_dir).filePath(QStringLiteral("licences"));
        const QString us_dir = QDir(app_dir).filePath(QStringLiteral("licenses"));
        if (QDir(uk_dir).exists()) {
            candidate = uk_dir;
        } else if (QDir(us_dir).exists()) {
            candidate = us_dir;
        }
    }

    if (candidate.isEmpty() || !QDir(candidate).exists()) {
        licence_status_label_->setText(QString::fromUtf8(strings::kLicenceNotInstalled));
        licence_status_label_->setVisible(true);
        return;
    }

    QDesktopServices::openUrl(QUrl::fromLocalFile(candidate));
    licence_status_label_->setText(QString::fromUtf8(strings::kLicenceOpened));
    licence_status_label_->setVisible(true);
}

QString MainWindow::visibleStateSummaryText() const {
    QStringList lines;
    append_if_visible(lines, nullptr, state_notice_label_);
    append_if_visible(lines, state_details_box_, service_version_label_);
    append_if_visible(lines, state_details_box_, engine_state_label_);
    append_if_visible(lines, state_details_box_, folder_watching_label_);
    append_if_visible(lines, state_details_box_, rules_state_label_);
    return lines.join(QLatin1Char('\n'));
}

QString MainWindow::visibleScanPageText() const {
    QStringList lines;
    append_if_visible(lines, nullptr, scan_notice_label_);
    append_if_visible(lines, scan_result_box_, scan_subject_label_);
    append_if_visible(lines, scan_result_box_, scan_location_label_);
    append_if_visible(lines, scan_result_box_, scan_size_label_);
    append_if_visible(lines, scan_result_box_, scan_timestamp_label_);
    append_if_visible(lines, scan_result_box_, scan_sha256_label_);
    append_if_visible(lines, scan_result_box_, scan_state_label_);
    append_if_visible(lines, scan_result_box_, scan_state_note_label_);
    append_if_visible(lines, scan_result_box_, scan_reason_label_);
    append_if_visible(lines, scan_result_box_, scan_verdict_label_);
    append_if_visible(lines, scan_result_box_, scan_score_label_);
    append_if_visible(lines, scan_result_box_, scan_engine_version_label_);
    append_if_visible(lines, scan_result_box_, scan_profile_label_);
    append_if_visible(lines, scan_result_box_, scan_rules_state_label_);
    append_if_visible(lines, scan_result_box_, scan_findings_heading_label_);
    append_if_visible(lines, scan_result_box_, scan_no_findings_label_);
    if (!scan_result_box_->isHidden() && !scan_findings_table_->isHidden()) {
        for (int r = 0; r < scan_findings_table_->rowCount(); ++r) {
            QStringList cells;
            for (int c = 0; c < scan_findings_table_->columnCount(); ++c) {
                const QTableWidgetItem* item = scan_findings_table_->item(r, c);
                if (item != nullptr) {
                    cells.push_back(item->text());
                }
            }
            lines.push_back(cells.join(QStringLiteral(" | ")));
        }
    }
    return lines.join(QLatin1Char('\n'));
}

QString MainWindow::visibleQuarantinePageText() const {
    QStringList lines;
    if (!quarantine_controls_box_->isHidden()) {
        lines.push_back(quarantine_refresh_button_->text());
    }
    append_if_visible(lines, nullptr, quarantine_notice_label_);
    if (!quarantine_table_->isHidden()) {
        for (int r = 0; r < quarantine_table_->rowCount(); ++r) {
            QStringList cells;
            for (int c = 0; c < quarantine_table_->columnCount(); ++c) {
                const QTableWidgetItem* item = quarantine_table_->item(r, c);
                if (item != nullptr) {
                    cells.push_back(item->text());
                }
            }
            lines.push_back(cells.join(QStringLiteral(" | ")));
        }
    }
    return lines.join(QLatin1Char('\n'));
}

QString MainWindow::visibleTrustedPageText() const {
    QStringList lines;
    if (!trusted_controls_box_->isHidden()) {
        lines.push_back(trusted_refresh_button_->text());
    }
    append_if_visible(lines, nullptr, trusted_notice_label_);
    return lines.join(QLatin1Char('\n'));
}

QString MainWindow::visibleAboutPageText() const {
    QStringList lines;
    append_if_visible(lines, nullptr, about_heading_label_);
    append_if_visible(lines, nullptr, about_accounts_label_);
    append_if_visible(lines, nullptr, about_malware_label_);
    append_if_visible(lines, nullptr, about_linux_label_);
    append_if_visible(lines, nullptr, about_licence_label_);
    append_if_visible(lines, nullptr, licence_status_label_);
    return lines.join(QLatin1Char('\n'));
}

void MainWindow::loadWindowGeometry() {
    if (!options_.persist_geometry) {
        return;
    }
    QSettings settings(QString::fromUtf8(strings::kSettingsOrg),
                       QString::fromUtf8(strings::kSettingsApp));
    if (settings.contains(QStringLiteral("window/size"))) {
        const QSize sz = settings.value(QStringLiteral("window/size")).toSize();
        if (sz.isValid() && sz.width() >= 680 && sz.height() >= 540) {
            resize(sz);
        }
    }
    if (settings.contains(QStringLiteral("window/pos"))) {
        move(settings.value(QStringLiteral("window/pos")).toPoint());
    }
}

void MainWindow::saveWindowGeometry() const {
    if (!options_.persist_geometry) {
        return;
    }
    QSettings settings(QString::fromUtf8(strings::kSettingsOrg),
                       QString::fromUtf8(strings::kSettingsApp));
    settings.setValue(QStringLiteral("window/size"), size());
    settings.setValue(QStringLiteral("window/pos"), pos());
}

}  // namespace mie::ui
