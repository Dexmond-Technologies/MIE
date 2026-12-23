#include "main_window.hpp"

#include <QApplication>
#include <QColor>
#include <QCoreApplication>
#include <QDateTime>
#include <QDesktopServices>
#include <QDir>
#include <QFileDialog>
#include <QFileInfo>
#include <QGridLayout>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QMessageBox>
#include <QProcess>
#include <QScrollArea>
#include <QSettings>
#include <QSizePolicy>
#include <QStyle>
#include <QUrl>
#include <QVBoxLayout>

#ifdef _WIN32
#include <windows.h>
#endif

#if defined(__linux__)
#include <cstdint>
#include <cstdio>

#include <QGuiApplication>
#include <QScreen>
#include <QWindow>
#include <qpa/qplatformnativeinterface.h>
#endif

#include "arctic_theme.hpp"
#include "text_sanitize.hpp"
#include "ui_strings.hpp"

namespace mie::ui {

namespace {

QString from_u8(const char* s) {
    return QString::fromUtf8(s);
}

#if defined(__linux__)
// On X11 (and XWayland) GNOME's window manager refuses an activation whose X time is older than the user's
// last input and only flags the window, leaving a minimised window minimised (owner hand check, MIE 1.1.2).
// Qt's xcb plugin sends the last X event time this process saw, which is old when the request comes from a
// second launch. So give Qt a fresh X server time first, through the xcb plugin's own native resources
// "gettimestamp" (QXcbConnection::getTimestamp) and "setapptime" (QXcbConnection::setTime). Qt then uses it
// for _NET_WM_USER_TIME and _NET_ACTIVE_WINDOW. Prints one line saying which happened. Other platforms: no-op.
void refresh_x_server_time(QWindow* handle) {
    if (QGuiApplication::platformName() != QStringLiteral("xcb")) {
        return;
    }
    QPlatformNativeInterface* native = QGuiApplication::platformNativeInterface();
    QScreen* screen = (handle != nullptr && handle->screen() != nullptr) ? handle->screen()
                                                                          : QGuiApplication::primaryScreen();
    std::uint32_t server_time = 0;
    if (native != nullptr && screen != nullptr) {
        server_time = static_cast<std::uint32_t>(
            reinterpret_cast<std::uintptr_t>(native->nativeResourceForScreen(QByteArrayLiteral("gettimestamp"), screen)));
    }
    const QPlatformNativeInterface::NativeResourceForScreenFunction set_app_time =
        (server_time != 0) ? native->nativeResourceFunctionForScreen(QByteArrayLiteral("setapptime")) : nullptr;
    if (set_app_time == nullptr) {
        std::fprintf(stderr, "%s\n", strings::kRaiseNoServerTime);
        std::fflush(stderr);
        return;
    }
    // The plugin returns setAppTime(QScreen*, xcb_timestamp_t) as a generic function pointer; xcb_timestamp_t is
    // a 32-bit unsigned integer. The cast goes through void (*)(), the form compilers accept as "any function".
    using SetAppTime = void (*)(QScreen*, std::uint32_t);
    using AnyFunction = void (*)();
    reinterpret_cast<SetAppTime>(reinterpret_cast<AnyFunction>(set_app_time))(screen, server_time);
    std::fprintf(stderr, "%s %u\n", strings::kRaiseWithServerTime, static_cast<unsigned>(server_time));
    std::fflush(stderr);
}
#endif

QString sanitize_untrusted_text(std::string_view raw, std::size_t max_cp = kDefaultMaxDisplayCodepoints) {
    return sanitize_external_text(raw, max_cp);
}

QString sanitize_untrusted_text(const QString& raw, std::size_t max_cp = kDefaultMaxDisplayCodepoints) {
    const QByteArray utf8 = raw.toUtf8();
    return sanitize_external_text(std::string_view(utf8.constData(), static_cast<std::size_t>(utf8.size())), max_cp);
}

QString rules_state_short_text(mie::RulesState state) {
    switch (state) {
        case mie::RulesState::On:
            return QStringLiteral("ON");
        case mie::RulesState::Degraded:
            return QStringLiteral("DEGRADED");
        case mie::RulesState::Off:
            return QStringLiteral("OFF");
    }
    return QStringLiteral("OFF");
}

QLabel* make_plain_label(const QString& text, QWidget* parent, bool selectable = false) {
    auto* label = new QLabel(text, parent);
    label->setTextFormat(Qt::PlainText);
    label->setOpenExternalLinks(false);
    label->setWordWrap(true);
    if (selectable) {
        label->setTextInteractionFlags(Qt::TextSelectableByMouse | Qt::TextSelectableByKeyboard);
    }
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

QString rules_state_text(mie::RulesState state) {
    switch (state) {
        case mie::RulesState::On:
            return from_u8(strings::kRulesOn);
        case mie::RulesState::Degraded:
            return from_u8(strings::kRulesDegraded);
        case mie::RulesState::Off:
            return from_u8(strings::kRulesOff);
    }
    return from_u8(strings::kRulesOff);
}

QString rules_tone(mie::RulesState state) {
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

QString scan_state_wire_text(mie::ScanState state) {
    switch (state) {
        case mie::ScanState::Scanned:
            return QStringLiteral("scanned");
        case mie::ScanState::NotFullyScanned:
            return QStringLiteral("not_fully_scanned");
        case mie::ScanState::NotScanned:
            return QStringLiteral("not_scanned");
    }
    return QStringLiteral("not_scanned");
}

QString verdict_tone(mie::ScanState state, const QString& verdict_text) {
    if (state != mie::ScanState::Scanned) {
        return QStringLiteral("error");
    }
    const QString upper = verdict_text.toUpper();
    if (upper.contains(QStringLiteral("MALICIOUS"))) {
        return QStringLiteral("malicious");
    }
    if (upper.contains(QStringLiteral("SUSPICIOUS"))) {
        return QStringLiteral("suspicious");
    }
    if (upper == QStringLiteral("CLEAN")) {
        return QStringLiteral("clean");
    }
    return QStringLiteral("error");
}

QColor verdict_cell_color(const QString& tone) {
    if (tone == QStringLiteral("malicious")) {
        return QColor(QStringLiteral("#B42336"));
    }
    if (tone == QStringLiteral("suspicious")) {
        return QColor(QStringLiteral("#966107"));
    }
    if (tone == QStringLiteral("clean")) {
        return QColor(QStringLiteral("#0C7552"));
    }
    return QColor(QStringLiteral("#536D82"));
}

QString format_byte_size(std::uint64_t bytes) {
    if (bytes < 1024u) {
        return QString::number(bytes) + QStringLiteral(" B");
    }
    const double kib = static_cast<double>(bytes) / 1024.0;
    if (kib < 1024.0) {
        return QString::number(kib, 'f', 1) + QStringLiteral(" KiB (") + QString::number(bytes) +
               QStringLiteral(" B)");
    }
    const double mib = kib / 1024.0;
    if (mib < 1024.0) {
        return QString::number(mib, 'f', 2) + QStringLiteral(" MiB (") + QString::number(bytes) +
               QStringLiteral(" B)");
    }
    const double gib = mib / 1024.0;
    return QString::number(gib, 'f', 2) + QStringLiteral(" GiB (") + QString::number(bytes) +
           QStringLiteral(" B)");
}

QString format_duration_ms(double ms) {
    if (ms < 1000.0) {
        return QString::number(ms, 'f', 1) + QStringLiteral(" ms");
    }
    return QString::number(ms / 1000.0, 'f', 2) + QStringLiteral(" s");
}

// Pure string path helpers: NEVER call QFileInfo::exists/size or touch the filesystem (preserves T-5).
QString extract_basename_string(const QString& path) {
    const int slash = std::max(path.lastIndexOf(QLatin1Char('/')), path.lastIndexOf(QLatin1Char('\\')));
    return slash >= 0 ? path.mid(slash + 1) : path;
}

QString infer_file_type_from_name(const QString& filename) {
    const int dot = filename.lastIndexOf(QLatin1Char('.'));
    if (dot <= 0 || dot == filename.size() - 1) {
        return QStringLiteral("File (no extension)");
    }
    const QString ext = filename.mid(dot).toLower();
    if (ext == QStringLiteral(".exe") || ext == QStringLiteral(".com")) {
        return QStringLiteral("Windows executable (") + ext + QStringLiteral(")");
    }
    if (ext == QStringLiteral(".dll") || ext == QStringLiteral(".sys") || ext == QStringLiteral(".ocx")) {
        return QStringLiteral("Windows binary library (") + ext + QStringLiteral(")");
    }
    if (ext == QStringLiteral(".msi") || ext == QStringLiteral(".msp")) {
        return QStringLiteral("Windows installer package (") + ext + QStringLiteral(")");
    }
    if (ext == QStringLiteral(".ps1") || ext == QStringLiteral(".bat") || ext == QStringLiteral(".cmd") ||
        ext == QStringLiteral(".vbs") || ext == QStringLiteral(".js") || ext == QStringLiteral(".hta") ||
        ext == QStringLiteral(".wsf")) {
        return QStringLiteral("Script file (") + ext + QStringLiteral(")");
    }
    if (ext == QStringLiteral(".pdf") || ext == QStringLiteral(".doc") || ext == QStringLiteral(".docx") ||
        ext == QStringLiteral(".xls") || ext == QStringLiteral(".xlsx") || ext == QStringLiteral(".rtf") ||
        ext == QStringLiteral(".lnk")) {
        return QStringLiteral("Document / shortcut (") + ext + QStringLiteral(")");
    }
    if (ext == QStringLiteral(".zip") || ext == QStringLiteral(".7z") || ext == QStringLiteral(".rar") ||
        ext == QStringLiteral(".cab") || ext == QStringLiteral(".gz") || ext == QStringLiteral(".tar") ||
        ext == QStringLiteral(".iso")) {
        return QStringLiteral("Archive container (") + ext + QStringLiteral(")");
    }
    if (ext == QStringLiteral(".txt") || ext == QStringLiteral(".log") || ext == QStringLiteral(".json") ||
        ext == QStringLiteral(".xml") || ext == QStringLiteral(".csv")) {
        return QStringLiteral("Text data (") + ext + QStringLiteral(")");
    }
    return QStringLiteral("Extension ") + ext;
}

QString resolve_licence_directory(const QString& override_dir) {
    if (!override_dir.isEmpty()) {
        return override_dir;
    }
    const QString app_dir = QCoreApplication::applicationDirPath();
    const QStringList candidates = {
        QDir(app_dir).filePath(QStringLiteral("licences")),
        QDir(app_dir).filePath(QStringLiteral("licenses")),
        QDir(app_dir).filePath(QStringLiteral("../share/doc/dexmond-mie")),
        QDir(app_dir).filePath(QStringLiteral("../share/doc/mie")),
        QStringLiteral("/usr/share/doc/dexmond-mie"),
    };
    for (const QString& candidate : candidates) {
        if (QFileInfo::exists(candidate) && QFileInfo(candidate).isDir()) {
            return QDir::cleanPath(candidate);
        }
    }
    return {};
}

QString channel_error_sentence(ChannelState state) {
    switch (state) {
        case ChannelState::ServiceNotRunning:
            return from_u8(strings::kServiceNotRunning);
        case ChannelState::HeldByOtherAccount:
            return from_u8(strings::kHeldByOtherAccount);
        case ChannelState::BadServiceAnswer:
            return from_u8(strings::kBadServiceAnswer);
        case ChannelState::Ok:
            return {};
    }
    return from_u8(strings::kServiceNotRunning);
}

}  // namespace

MainWindow::MainWindow(MainWindowOptions options, QWidget* parent)
    : QMainWindow(parent),
      options_(std::move(options)),
      client_(options_.endpoint_override, options_.connect_fn, this),
      refresh_timer_(this) {
    setWindowTitle(from_u8(strings::kProductName) + QStringLiteral(" — ") +
                   from_u8(strings::kHeaderSubtitle));
    setWindowIcon(make_program_icon());
    setMinimumSize(940, 620);
    resize(1280, 760);
    setStyleSheet(arctic_stylesheet());

    buildUi();
    setupTray();
    loadWindowGeometry();

    connect(&client_, &ServiceClient::statusFinished, this, &MainWindow::onStatusFinished);
    connect(&client_, &ServiceClient::scanFinished, this, &MainWindow::onScanFinished);
    connect(&client_, &ServiceClient::quarantineListFinished, this, &MainWindow::onQuarantineFinished);
    connect(&client_, &ServiceClient::quarantineActionFinished, this, &MainWindow::onQuarantineActionFinished);
    connect(&client_, &ServiceClient::trustedListFinished, this, &MainWindow::onTrustedFinished);

    if (options_.refresh_interval_ms > 0) {
        refresh_timer_.setInterval(options_.refresh_interval_ms);
        connect(&refresh_timer_, &QTimer::timeout, this, &MainWindow::refreshStatus);
        refresh_timer_.start();
    }

    if (options_.auto_initial_refresh) {
        refreshStatus();
        refreshQuarantine();
        refreshTrusted();
    }
}

MainWindow::~MainWindow() {
    refresh_timer_.stop();
    saveWindowGeometry();
    if (tray_icon_ != nullptr) {
        tray_icon_->hide();
    }
}

void MainWindow::buildUi() {
    auto* root = new QWidget(this);
    root->setObjectName(QStringLiteral("arcticRoot"));
    auto* root_layout = new QVBoxLayout(root);
    root_layout->setContentsMargins(0, 0, 0, 0);
    root_layout->setSpacing(0);

    // 1. Top application toolbar header with original Dexmond favicon & live telemetry pills
    root_layout->addWidget(buildHeader());

    // 2. Scrollable 2-column desktop workstation canvas (fits cleanly without scrolling on 1280x760+)
    auto* scroll = new QScrollArea(root);
    scroll->setObjectName(QStringLiteral("workspaceScroll"));
    scroll->setWidgetResizable(true);
    scroll->setFrameShape(QFrame::NoFrame);

    auto* canvas = new ArcticGlassCanvas(scroll);
    auto* canvas_layout = new QVBoxLayout(canvas);
    canvas_layout->setContentsMargins(14, 12, 14, 12);
    canvas_layout->setSpacing(10);

    // Full-width alert banner (shown ONLY when service is offline, held by another account, degraded, or absent)
    state_notice_label_ = make_plain_label(from_u8(strings::kCheckingService), canvas, true);
    state_notice_label_->setObjectName(QStringLiteral("serviceNoticeBanner"));
    canvas_layout->addWidget(state_notice_label_);

    // Balanced 2-column commercial workstation grid
    auto* grid_row = new QHBoxLayout();
    grid_row->setContentsMargins(0, 0, 0, 0);
    grid_row->setSpacing(10);

    // ---- LEFT COLUMN (~61% width): Primary Inspection Workflow ----
    auto* left_col = new QVBoxLayout();
    left_col->setContentsMargins(0, 0, 0, 0);
    left_col->setSpacing(8);
    left_col->addWidget(buildInspectionCard());
    left_col->addWidget(buildResultsCard(), 1);
    left_col->addWidget(buildActivityCard());

    // ---- RIGHT COLUMN (~39% width): Contextual Security Operations ----
    auto* right_col = new QVBoxLayout();
    right_col->setContentsMargins(0, 0, 0, 0);
    right_col->setSpacing(8);
    right_col->addWidget(buildSystemCard());
    right_col->addWidget(buildQuarantineCard(), 1);
    right_col->addWidget(buildTrustedCard());
    right_col->addWidget(buildAboutCard());

    grid_row->addLayout(left_col, 61);
    grid_row->addLayout(right_col, 39);

    canvas_layout->addLayout(grid_row, 1);

    scroll->setWidget(canvas);
    root_layout->addWidget(scroll, 1);

    setCentralWidget(root);
}

QWidget* MainWindow::buildHeader() {
    auto* header = new NeonGlassHeader(this);

    auto* row = new QHBoxLayout(header);
    row->setContentsMargins(16, 8, 16, 10);
    row->setSpacing(12);

    // Original Dexmond favicon.jpeg inside a neon cyan glass medallion
    auto* logo = new QLabel(header);
    logo->setObjectName(QStringLiteral("headerLogoMedallion"));
    logo->setPixmap(make_dexmond_logo_pixmap(32));
    logo->setFixedSize(40, 40);
    logo->setAlignment(Qt::AlignCenter);

    auto* brand_col = new QVBoxLayout();
    brand_col->setContentsMargins(0, 0, 0, 0);
    brand_col->setSpacing(1);

    auto* brand_top = new QHBoxLayout();
    brand_top->setContentsMargins(0, 0, 0, 0);
    brand_top->setSpacing(8);

    auto* brand = make_plain_label(from_u8(strings::kHeaderBrand), header);
    brand->setObjectName(QStringLiteral("headerBrand"));
    brand->setWordWrap(false);

    header_version_pill_ = make_plain_label(from_u8(strings::kHeaderVersionDefault), header);
    header_version_pill_->setObjectName(QStringLiteral("headerVersionPill"));
    header_version_pill_->setWordWrap(false);

    brand_top->addWidget(brand);
    brand_top->addWidget(header_version_pill_);
    brand_top->addStretch(1);

    auto* subtitle = make_plain_label(from_u8(strings::kHeaderSubtitle), header);
    subtitle->setObjectName(QStringLiteral("headerSubtitle"));
    subtitle->setWordWrap(false);

    brand_col->addLayout(brand_top);
    brand_col->addWidget(subtitle);

    header_engine_pill_ = make_plain_label(from_u8(strings::kHeaderEngineOffline), header);
    header_engine_pill_->setObjectName(QStringLiteral("headerStatusPill"));
    header_engine_pill_->setWordWrap(false);

    header_rules_pill_ = make_plain_label(from_u8(strings::kRulesOff), header);
    header_rules_pill_->setObjectName(QStringLiteral("headerStatusPill"));
    header_rules_pill_->setWordWrap(false);

    header_refresh_time_ = make_plain_label(QStringLiteral("--:--:--"), header);
    header_refresh_time_->setObjectName(QStringLiteral("headerTimestamp"));
    header_refresh_time_->setWordWrap(false);

    state_start_service_button_ = new QPushButton(from_u8(strings::kButtonStartService), header);
    state_start_service_button_->setObjectName(QStringLiteral("primaryButton"));
    state_start_service_button_->hide();
    connect(state_start_service_button_, &QPushButton::clicked, this, [this]() {
        startBackgroundService();
    });

    state_refresh_button_ = new QPushButton(from_u8(strings::kButtonRefresh), header);
    state_refresh_button_->setObjectName(QStringLiteral("compactButton"));
    connect(state_refresh_button_, &QPushButton::clicked, this, [this]() {
        refreshStatus();
        refreshQuarantine();
    });

    row->addWidget(logo, 0, Qt::AlignVCenter);
    row->addLayout(brand_col);
    row->addStretch(1);
    row->addWidget(header_engine_pill_, 0, Qt::AlignVCenter);
    row->addWidget(header_rules_pill_, 0, Qt::AlignVCenter);
    row->addWidget(header_refresh_time_, 0, Qt::AlignVCenter);
    row->addWidget(state_start_service_button_, 0, Qt::AlignVCenter);
    row->addWidget(state_refresh_button_, 0, Qt::AlignVCenter);

    return header;
}

QWidget* MainWindow::buildInspectionCard() {
    auto* card = new WorkstationCard(from_u8(strings::kPanelInspectionTitle), this);
    auto* layout = card->bodyLayout();
    layout->setSpacing(9);

    // Compact horizontal drag-and-drop zone (path-only T-5)
    drop_zone_ = new DropZoneWidget(from_u8(strings::kDropPrimary),
                                    from_u8(strings::kDropSecondary),
                                    card);
    connect(drop_zone_, &DropZoneWidget::filePathDropped, this, &MainWindow::onFilePathDropped);
    connect(drop_zone_, &DropZoneWidget::activated, this, &MainWindow::onChooseScanFile);
    layout->addWidget(drop_zone_);

    // Action bar: path input + SELECT FILE + SCAN + CLEAR
    scan_controls_box_ = new QWidget(card);
    auto* controls_row = new QHBoxLayout(scan_controls_box_);
    controls_row->setContentsMargins(0, 0, 0, 0);
    controls_row->setSpacing(7);

    scan_path_edit_ = new QLineEdit(scan_controls_box_);
    scan_path_edit_->setPlaceholderText(from_u8(strings::kScanPathPlaceholder));
    connect(scan_path_edit_, &QLineEdit::returnPressed, this, &MainWindow::submitScan);
    connect(scan_path_edit_, &QLineEdit::textChanged, this, &MainWindow::onScanPathTextChanged);

    scan_choose_button_ = new QPushButton(from_u8(strings::kScanChooseButton), scan_controls_box_);
    scan_choose_button_->setObjectName(QStringLiteral("selectFileButton"));
    connect(scan_choose_button_, &QPushButton::clicked, this, &MainWindow::onChooseScanFile);

    scan_submit_button_ = new QPushButton(from_u8(strings::kScanSubmitButton), scan_controls_box_);
    scan_submit_button_->setObjectName(QStringLiteral("primaryScanButton"));
    connect(scan_submit_button_, &QPushButton::clicked, this, &MainWindow::submitScan);

    scan_clear_button_ = new QPushButton(from_u8(strings::kScanClearButton), scan_controls_box_);
    scan_clear_button_->setObjectName(QStringLiteral("subtleButton"));
    connect(scan_clear_button_, &QPushButton::clicked, this, &MainWindow::clearScanWorkspace);

    controls_row->addWidget(scan_path_edit_, 1);
    controls_row->addWidget(scan_choose_button_);
    controls_row->addWidget(scan_submit_button_);
    controls_row->addWidget(scan_clear_button_);
    layout->addWidget(scan_controls_box_);

    // Pre-scan selected file summary strip (pure path-string metadata ONLY — preserves T-5 zero-handle rule!)
    selected_file_strip_ = new QFrame(card);
    selected_file_strip_->setObjectName(QStringLiteral("selectedFileStrip"));
    auto* sel_layout = new QHBoxLayout(selected_file_strip_);
    sel_layout->setContentsMargins(10, 5, 10, 5);
    sel_layout->setSpacing(10);

    selected_file_name_label_ = make_plain_label(QString{}, selected_file_strip_, true);
    selected_file_name_label_->setObjectName(QStringLiteral("selectedFileName"));
    selected_file_name_label_->setWordWrap(false);
    selected_file_meta_label_ = make_plain_label(QString{}, selected_file_strip_, true);
    selected_file_meta_label_->setObjectName(QStringLiteral("selectedFileMeta"));
    selected_file_meta_label_->setWordWrap(false);

    sel_layout->addWidget(selected_file_name_label_);
    sel_layout->addWidget(selected_file_meta_label_, 1);
    selected_file_strip_->hide();
    layout->addWidget(selected_file_strip_);

    // Active scan progress strip
    scan_progress_box_ = new QFrame(card);
    scan_progress_box_->setObjectName(QStringLiteral("progressStrip"));
    auto* prog_layout = new QVBoxLayout(scan_progress_box_);
    prog_layout->setContentsMargins(10, 8, 10, 8);
    prog_layout->setSpacing(5);

    auto* prog_header = new QHBoxLayout();
    prog_header->setContentsMargins(0, 0, 0, 0);
    scan_progress_file_label_ = make_plain_label(QString{}, scan_progress_box_);
    scan_progress_file_label_->setObjectName(QStringLiteral("metaLabel"));
    scan_progress_stage_label_ = make_plain_label(from_u8(strings::kScanProgressStage), scan_progress_box_);
    scan_progress_stage_label_->setObjectName(QStringLiteral("mutedText"));
    scan_progress_stage_label_->setWordWrap(false);
    prog_header->addWidget(scan_progress_file_label_, 1);
    prog_header->addWidget(scan_progress_stage_label_, 0, Qt::AlignRight);
    prog_layout->addLayout(prog_header);

    scan_progress_bar_ = new QProgressBar(scan_progress_box_);
    scan_progress_bar_->setObjectName(QStringLiteral("arcticProgress"));
    scan_progress_bar_->setRange(0, 0);
    scan_progress_bar_->setTextVisible(false);
    prog_layout->addWidget(scan_progress_bar_);
    scan_progress_box_->hide();
    layout->addWidget(scan_progress_box_);

    // Inline scan error / status notice
    scan_notice_label_ = make_plain_label(QString{}, card, true);
    scan_notice_label_->setObjectName(QStringLiteral("inlineNotice"));
    scan_notice_label_->hide();
    layout->addWidget(scan_notice_label_);

    return card;
}

QWidget* MainWindow::buildResultsCard() {
    auto* card = new WorkstationCard(from_u8(strings::kPanelResultsTitle), this);
    auto* layout = card->bodyLayout();
    layout->setSpacing(8);

    // Refined empty state shown before the first scan or after Clear
    scan_empty_box_ = new QFrame(card);
    scan_empty_box_->setObjectName(QStringLiteral("emptyResultState"));
    scan_empty_box_->setMinimumHeight(148);
    auto* empty_layout = new QVBoxLayout(scan_empty_box_);
    empty_layout->setContentsMargins(16, 22, 16, 22);
    empty_layout->setSpacing(6);
    empty_layout->setAlignment(Qt::AlignCenter);

    auto* empty_icon = new QLabel(scan_empty_box_);
    empty_icon->setPixmap(make_idle_reticle_pixmap(44));
    empty_icon->setAlignment(Qt::AlignCenter);

    auto* empty_title = make_plain_label(from_u8(strings::kScanEmptyTitle), scan_empty_box_);
    empty_title->setObjectName(QStringLiteral("emptyTitle"));
    empty_title->setAlignment(Qt::AlignCenter);

    auto* empty_sub = make_plain_label(from_u8(strings::kScanEmptySubtitle), scan_empty_box_);
    empty_sub->setObjectName(QStringLiteral("emptySubtitle"));
    empty_sub->setAlignment(Qt::AlignCenter);

    empty_layout->addWidget(empty_icon);
    empty_layout->addWidget(empty_title);
    empty_layout->addWidget(empty_sub);
    layout->addWidget(scan_empty_box_);

    // Dedicated results panel (hidden until a real scan result arrives)
    scan_result_box_ = new QFrame(card);
    scan_result_box_->setObjectName(QStringLiteral("resultPanel"));
    auto* res_layout = new QVBoxLayout(scan_result_box_);
    res_layout->setContentsMargins(10, 2, 0, 2);
    res_layout->setSpacing(7);

    // Verdict & Score action banner
    auto* verdict_banner = new QFrame(scan_result_box_);
    verdict_banner->setObjectName(QStringLiteral("verdictBanner"));
    verdict_banner->setSizePolicy(QSizePolicy::Expanding, QSizePolicy::Fixed);
    auto* verdict_row = new QHBoxLayout(verdict_banner);
    verdict_row->setContentsMargins(9, 6, 9, 6);
    verdict_row->setSpacing(8);

    scan_verdict_label_ = make_plain_label(QString{}, verdict_banner, true);
    scan_verdict_label_->setObjectName(QStringLiteral("verdictBadge"));
    scan_verdict_label_->setWordWrap(false);

    scan_score_label_ = make_plain_label(QString{}, verdict_banner, true);
    scan_score_label_->setObjectName(QStringLiteral("scorePill"));
    scan_score_label_->setWordWrap(false);

    scan_quarantine_button_ = new QPushButton(from_u8(strings::kQuarantineAddButton), verdict_banner);
    scan_quarantine_button_->setObjectName(QStringLiteral("dangerButton"));
    scan_quarantine_button_->hide();
    connect(scan_quarantine_button_, &QPushButton::clicked, this, &MainWindow::onQuarantineScannedFile);

    verdict_row->addWidget(scan_verdict_label_);
    verdict_row->addWidget(scan_score_label_);
    verdict_row->addStretch(1);
    verdict_row->addWidget(scan_quarantine_button_);
    res_layout->addWidget(verdict_banner);

    // Incomplete / Not-scanned summary & reason lines
    scan_state_note_label_ = make_plain_label(QString{}, scan_result_box_, true);
    scan_state_note_label_->setObjectName(QStringLiteral("sectionSubheading"));
    scan_state_note_label_->hide();

    scan_reason_label_ = make_plain_label(QString{}, scan_result_box_, true);
    scan_reason_label_->setObjectName(QStringLiteral("metaLabel"));
    scan_reason_label_->hide();

    res_layout->addWidget(scan_state_note_label_);
    res_layout->addWidget(scan_reason_label_);

    // Structured 2-column technical metadata grid
    auto* meta_box = new QFrame(scan_result_box_);
    meta_box->setObjectName(QStringLiteral("metaGridBox"));
    meta_box->setSizePolicy(QSizePolicy::Expanding, QSizePolicy::Fixed);
    auto* meta_grid = new QGridLayout(meta_box);
    meta_grid->setContentsMargins(10, 8, 10, 8);
    meta_grid->setHorizontalSpacing(14);
    meta_grid->setVerticalSpacing(4);
    meta_grid->setColumnStretch(0, 3);
    meta_grid->setColumnStretch(1, 2);

    scan_subject_label_ = make_plain_label(QString{}, meta_box, true);
    scan_subject_label_->setObjectName(QStringLiteral("metaLabel"));

    scan_size_label_ = make_plain_label(QString{}, meta_box, true);
    scan_size_label_->setObjectName(QStringLiteral("metaLabel"));

    scan_location_label_ = make_plain_label(QString{}, meta_box, true);
    scan_location_label_->setObjectName(QStringLiteral("metaLabel"));

    scan_duration_label_ = make_plain_label(QString{}, meta_box, true);
    scan_duration_label_->setObjectName(QStringLiteral("metaLabel"));

    scan_state_label_ = make_plain_label(QString{}, meta_box, true);
    scan_state_label_->setObjectName(QStringLiteral("metaLabel"));

    scan_timestamp_label_ = make_plain_label(QString{}, meta_box, true);
    scan_timestamp_label_->setObjectName(QStringLiteral("metaLabel"));

    scan_sha256_label_ = make_plain_label(QString{}, meta_box, true);
    scan_sha256_label_->setObjectName(QStringLiteral("metaMono"));

    auto* producer_row = new QHBoxLayout();
    producer_row->setContentsMargins(0, 2, 0, 0);
    producer_row->setSpacing(14);
    scan_engine_version_label_ = make_plain_label(QString{}, meta_box, true);
    scan_engine_version_label_->setObjectName(QStringLiteral("mutedText"));
    scan_engine_version_label_->setWordWrap(false);
    scan_profile_label_ = make_plain_label(QString{}, meta_box, true);
    scan_profile_label_->setObjectName(QStringLiteral("mutedText"));
    scan_profile_label_->setWordWrap(false);
    scan_rules_state_label_ = make_plain_label(QString{}, meta_box, true);
    scan_rules_state_label_->setObjectName(QStringLiteral("mutedText"));
    scan_rules_state_label_->setWordWrap(false);
    producer_row->addWidget(scan_engine_version_label_);
    producer_row->addWidget(scan_profile_label_);
    producer_row->addWidget(scan_rules_state_label_);
    producer_row->addStretch(1);

    meta_grid->addWidget(scan_subject_label_, 0, 0);
    meta_grid->addWidget(scan_size_label_, 0, 1);
    meta_grid->addWidget(scan_location_label_, 1, 0);
    meta_grid->addWidget(scan_duration_label_, 1, 1);
    meta_grid->addWidget(scan_state_label_, 2, 0);
    meta_grid->addWidget(scan_timestamp_label_, 2, 1);
    meta_grid->addWidget(scan_sha256_label_, 3, 0, 1, 2);
    meta_grid->addLayout(producer_row, 4, 0, 1, 2);
    res_layout->addWidget(meta_box);

    // Detection indicators & rule matches table
    scan_findings_heading_label_ = make_plain_label(from_u8(strings::kScanFindingsHeading), scan_result_box_);
    scan_findings_heading_label_->setObjectName(QStringLiteral("sectionSubheading"));
    scan_no_findings_label_ = make_plain_label(from_u8(strings::kScanNoFindings), scan_result_box_);
    scan_no_findings_label_->setObjectName(QStringLiteral("mutedText"));

    scan_findings_table_ = new QTableWidget(0, 5, scan_result_box_);
    scan_findings_table_->setHorizontalHeaderLabels({
        from_u8(strings::kFindingColCategory),
        from_u8(strings::kFindingColFamily),
        from_u8(strings::kFindingColWeight),
        from_u8(strings::kFindingColFloor),
        from_u8(strings::kFindingColDescription),
    });
    scan_findings_table_->setEditTriggers(QAbstractItemView::NoEditTriggers);
    scan_findings_table_->setSelectionBehavior(QAbstractItemView::SelectRows);
    scan_findings_table_->setSelectionMode(QAbstractItemView::SingleSelection);
    scan_findings_table_->setAlternatingRowColors(true);
    scan_findings_table_->setShowGrid(false);
    scan_findings_table_->verticalHeader()->setVisible(false);
    scan_findings_table_->verticalHeader()->setDefaultSectionSize(26);
    scan_findings_table_->horizontalHeader()->setSectionResizeMode(0, QHeaderView::ResizeToContents);
    scan_findings_table_->horizontalHeader()->setSectionResizeMode(1, QHeaderView::ResizeToContents);
    scan_findings_table_->horizontalHeader()->setSectionResizeMode(2, QHeaderView::ResizeToContents);
    scan_findings_table_->horizontalHeader()->setSectionResizeMode(3, QHeaderView::ResizeToContents);
    scan_findings_table_->horizontalHeader()->setSectionResizeMode(4, QHeaderView::Stretch);
    scan_findings_table_->setMinimumHeight(88);
    scan_findings_table_->setSizePolicy(QSizePolicy::Expanding, QSizePolicy::Expanding);

    scan_findings_heading_label_->setSizePolicy(QSizePolicy::Expanding, QSizePolicy::Fixed);
    res_layout->addWidget(scan_findings_heading_label_);
    res_layout->addWidget(scan_no_findings_label_);
    res_layout->addWidget(scan_findings_table_, 1);

    scan_result_box_->hide();
    layout->addWidget(scan_result_box_);

    return card;
}

QWidget* MainWindow::buildActivityCard() {
    activity_card_ = new WorkstationCard(from_u8(strings::kPanelActivityTitle), this);
    activity_card_->setBadgeText(QStringLiteral("0 scans"));
    auto* layout = activity_card_->bodyLayout();
    layout->setSpacing(6);

    activity_empty_label_ = make_plain_label(from_u8(strings::kActivityEmpty), activity_card_);
    activity_empty_label_->setObjectName(QStringLiteral("mutedText"));
    layout->addWidget(activity_empty_label_);

    activity_table_ = new QTableWidget(0, 5, activity_card_);
    activity_table_->setHorizontalHeaderLabels({
        from_u8(strings::kActivityColTime),
        from_u8(strings::kActivityColFile),
        from_u8(strings::kActivityColVerdict),
        from_u8(strings::kActivityColScore),
        from_u8(strings::kActivityColDuration),
    });
    activity_table_->setEditTriggers(QAbstractItemView::NoEditTriggers);
    activity_table_->setSelectionBehavior(QAbstractItemView::SelectRows);
    activity_table_->setSelectionMode(QAbstractItemView::SingleSelection);
    activity_table_->setAlternatingRowColors(true);
    activity_table_->setShowGrid(false);
    activity_table_->verticalHeader()->setVisible(false);
    activity_table_->verticalHeader()->setDefaultSectionSize(24);
    activity_table_->horizontalHeader()->setSectionResizeMode(0, QHeaderView::ResizeToContents);
    activity_table_->horizontalHeader()->setSectionResizeMode(1, QHeaderView::Stretch);
    activity_table_->horizontalHeader()->setSectionResizeMode(2, QHeaderView::ResizeToContents);
    activity_table_->horizontalHeader()->setSectionResizeMode(3, QHeaderView::ResizeToContents);
    activity_table_->horizontalHeader()->setSectionResizeMode(4, QHeaderView::ResizeToContents);
    activity_table_->setMinimumHeight(68);
    activity_table_->setMaximumHeight(112);
    activity_table_->hide();
    layout->addWidget(activity_table_);

    return activity_card_;
}

QWidget* MainWindow::buildSystemCard() {
    auto* card = new WorkstationCard(from_u8(strings::kPanelSystemTitle), this);
    auto* layout = card->bodyLayout();
    layout->setSpacing(6);

    state_details_box_ = new QFrame(card);
    state_details_box_->setObjectName(QStringLiteral("telemetryBox"));
    auto* grid = new QGridLayout(state_details_box_);
    grid->setContentsMargins(10, 8, 10, 8);
    grid->setHorizontalSpacing(10);
    grid->setVerticalSpacing(5);

    engine_state_label_ = make_plain_label(QString{}, state_details_box_, true);
    engine_state_label_->setObjectName(QStringLiteral("telemetryItem"));

    rules_state_label_ = make_plain_label(QString{}, state_details_box_, true);
    rules_state_label_->setObjectName(QStringLiteral("telemetryItem"));

    service_version_label_ = make_plain_label(QString{}, state_details_box_, true);
    service_version_label_->setObjectName(QStringLiteral("telemetryMuted"));

    folder_watching_label_ = make_plain_label(QString{}, state_details_box_, true);
    folder_watching_label_->setObjectName(QStringLiteral("telemetryMuted"));

    last_refresh_label_ = make_plain_label(from_u8(strings::kLabelLastRefreshNever), state_details_box_, true);
    last_refresh_label_->setObjectName(QStringLiteral("telemetryMuted"));

    grid->addWidget(engine_state_label_, 0, 0);
    grid->addWidget(rules_state_label_, 0, 1);
    grid->addWidget(service_version_label_, 1, 0);
    grid->addWidget(folder_watching_label_, 1, 1);
    grid->addWidget(last_refresh_label_, 2, 0, 1, 2);

    state_details_box_->hide();
    layout->addWidget(state_details_box_);

    return card;
}

QWidget* MainWindow::buildQuarantineCard() {
    quarantine_card_ = new WorkstationCard(from_u8(strings::kPanelQuarantineTitle), this);
    quarantine_card_->setBadgeText(QStringLiteral("0 items"));

    quarantine_refresh_button_ = new QPushButton(from_u8(strings::kQuarantineRefreshButton), quarantine_card_);
    quarantine_refresh_button_->setObjectName(QStringLiteral("compactButton"));
    connect(quarantine_refresh_button_, &QPushButton::clicked, this, &MainWindow::refreshQuarantine);
    quarantine_card_->addHeaderWidget(quarantine_refresh_button_);

    auto* layout = quarantine_card_->bodyLayout();
    layout->setSpacing(7);

    quarantine_notice_label_ = make_plain_label(from_u8(strings::kQuarantineEmpty), quarantine_card_, true);
    quarantine_notice_label_->setObjectName(QStringLiteral("mutedText"));
    layout->addWidget(quarantine_notice_label_);

    quarantine_controls_box_ = new QWidget(quarantine_card_);
    auto* controls_layout = new QVBoxLayout(quarantine_controls_box_);
    controls_layout->setContentsMargins(0, 0, 0, 0);
    controls_layout->setSpacing(7);

    quarantine_table_ = new QTableWidget(0, 6, quarantine_controls_box_);
    quarantine_table_->setHorizontalHeaderLabels({
        from_u8(strings::kQuarantineColId),
        from_u8(strings::kQuarantineColPath),
        from_u8(strings::kQuarantineColVerdict),
        from_u8(strings::kQuarantineColScore),
        from_u8(strings::kQuarantineColSha256),
        from_u8(strings::kQuarantineColTime),
    });
    quarantine_table_->setEditTriggers(QAbstractItemView::NoEditTriggers);
    quarantine_table_->setSelectionBehavior(QAbstractItemView::SelectRows);
    quarantine_table_->setSelectionMode(QAbstractItemView::SingleSelection);
    quarantine_table_->setAlternatingRowColors(true);
    quarantine_table_->setShowGrid(false);
    quarantine_table_->setWordWrap(false);
    quarantine_table_->setTextElideMode(Qt::ElideLeft);
    quarantine_table_->verticalHeader()->setVisible(false);
    quarantine_table_->verticalHeader()->setDefaultSectionSize(25);
    quarantine_table_->horizontalHeader()->setMinimumSectionSize(44);
    quarantine_table_->horizontalHeader()->setSectionResizeMode(0, QHeaderView::ResizeToContents);
    quarantine_table_->horizontalHeader()->setSectionResizeMode(1, QHeaderView::Stretch);
    quarantine_table_->horizontalHeader()->setSectionResizeMode(2, QHeaderView::ResizeToContents);
    quarantine_table_->horizontalHeader()->setSectionResizeMode(3, QHeaderView::ResizeToContents);
    quarantine_table_->horizontalHeader()->setSectionResizeMode(4, QHeaderView::ResizeToContents);
    quarantine_table_->horizontalHeader()->setSectionResizeMode(5, QHeaderView::ResizeToContents);
    // Keep ID & SHA-256 in the table model (for tests/selection/tooltips) while giving Original path,
    // Verdict, Score and Timestamp full clean visual width in the contextual operations column.
    quarantine_table_->setColumnHidden(0, true);
    quarantine_table_->setColumnHidden(4, true);
    quarantine_table_->setMinimumHeight(100);
    connect(quarantine_table_, &QTableWidget::itemSelectionChanged, this, &MainWindow::onQuarantineSelectionChanged);
    connect(quarantine_table_, &QTableWidget::currentCellChanged, this,
            [this](int, int, int, int) { onQuarantineSelectionChanged(); });
    controls_layout->addWidget(quarantine_table_, 1);

    auto* btn_row = new QHBoxLayout();
    btn_row->setContentsMargins(0, 0, 0, 0);
    btn_row->setSpacing(7);

    quarantine_restore_button_ =
        new QPushButton(from_u8(strings::kQuarantineRestoreButton), quarantine_controls_box_);
    quarantine_restore_button_->setObjectName(QStringLiteral("compactButton"));
    quarantine_restore_button_->setEnabled(false);

    quarantine_delete_button_ =
        new QPushButton(from_u8(strings::kQuarantineDeleteButton), quarantine_controls_box_);
    quarantine_delete_button_->setObjectName(QStringLiteral("dangerButton"));
    quarantine_delete_button_->setEnabled(false);

    connect(quarantine_restore_button_, &QPushButton::clicked, this, &MainWindow::onRestoreSelectedQuarantine);
    connect(quarantine_delete_button_, &QPushButton::clicked, this, &MainWindow::onDeleteSelectedQuarantine);

    btn_row->addWidget(quarantine_restore_button_);
    btn_row->addWidget(quarantine_delete_button_);
    btn_row->addStretch(1);
    controls_layout->addLayout(btn_row);

    quarantine_controls_box_->hide();
    layout->addWidget(quarantine_controls_box_, 1);

    return quarantine_card_;
}

QWidget* MainWindow::buildTrustedCard() {
    auto* card = new WorkstationCard(from_u8(strings::kPanelTrustedTitle), this);
    auto* layout = card->bodyLayout();
    layout->setSpacing(6);

    trusted_notice_label_ = make_plain_label(QString{}, card, true);
    trusted_notice_label_->setObjectName(QStringLiteral("mutedText"));
    layout->addWidget(trusted_notice_label_);

    trusted_controls_box_ = new QWidget(card);
    auto* controls_layout = new QHBoxLayout(trusted_controls_box_);
    controls_layout->setContentsMargins(0, 0, 0, 0);
    trusted_refresh_button_ = new QPushButton(from_u8(strings::kTrustedRefreshButton), trusted_controls_box_);
    trusted_refresh_button_->setObjectName(QStringLiteral("compactButton"));
    connect(trusted_refresh_button_, &QPushButton::clicked, this, &MainWindow::refreshTrusted);
    controls_layout->addWidget(trusted_refresh_button_);
    controls_layout->addStretch(1);
    trusted_controls_box_->hide();
    layout->addWidget(trusted_controls_box_);

    return card;
}

QWidget* MainWindow::buildAboutCard() {
    auto* card = new WorkstationCard(from_u8(strings::kPanelAboutTitle), this);

    open_licences_button_ = new QPushButton(from_u8(strings::kAboutOpenLicencesButton), card);
    open_licences_button_->setObjectName(QStringLiteral("compactButton"));
    connect(open_licences_button_, &QPushButton::clicked, this, &MainWindow::onOpenLicenceTexts);
    card->addHeaderWidget(open_licences_button_);

    auto* layout = card->bodyLayout();
    layout->setSpacing(4);

    about_accounts_label_ = make_plain_label(from_u8(strings::kAboutAccountsSentence), card, true);
    about_accounts_label_->setObjectName(QStringLiteral("aboutBody"));

    about_scope_label_ = make_plain_label(from_u8(strings::kAboutScopeSentence), card, true);
    about_scope_label_->setObjectName(QStringLiteral("aboutBody"));

    about_preview_label_ = make_plain_label(from_u8(strings::kAboutPreviewSentence), card, true);
    about_preview_label_->setObjectName(QStringLiteral("aboutBody"));

    about_licence_label_ = make_plain_label(from_u8(strings::kAboutLicenceNote), card, true);
    about_licence_label_->setObjectName(QStringLiteral("aboutBody"));

    layout->addWidget(about_accounts_label_);
    layout->addWidget(about_scope_label_);
    layout->addWidget(about_preview_label_);
    layout->addWidget(about_licence_label_);

    licence_status_label_ = make_plain_label(QString{}, card, true);
    licence_status_label_->setObjectName(QStringLiteral("mutedText"));
    licence_status_label_->hide();
    layout->addWidget(licence_status_label_);

    return card;
}

void MainWindow::setupTray() {
    const bool tray_available =
        options_.tray_available_override.has_value()
            ? *options_.tray_available_override
            : QSystemTrayIcon::isSystemTrayAvailable();
    if (!tray_available) {
        return;
    }

    tray_icon_ = new QSystemTrayIcon(make_program_icon(), this);
    tray_menu_ = new QMenu(this);

    tray_state_action_ = tray_menu_->addAction(from_u8(strings::kTrayChecking));
    tray_state_action_->setEnabled(false);
    tray_menu_->addSeparator();

    tray_open_action_ = tray_menu_->addAction(from_u8(strings::kTrayMenuOpen));
    tray_refresh_action_ = tray_menu_->addAction(from_u8(strings::kTrayMenuRefresh));
    tray_menu_->addSeparator();
    tray_quit_action_ = tray_menu_->addAction(from_u8(strings::kTrayMenuQuit));

    connect(tray_open_action_, &QAction::triggered, this, &MainWindow::bringToFront);
    connect(tray_refresh_action_, &QAction::triggered, this, &MainWindow::refreshStatus);
    connect(tray_quit_action_, &QAction::triggered, this, &MainWindow::quitProgram);
    connect(tray_icon_, &QSystemTrayIcon::activated, this,
            [this](QSystemTrayIcon::ActivationReason reason) {
                if (reason == QSystemTrayIcon::Trigger || reason == QSystemTrayIcon::DoubleClick) {
                    bringToFront();
                }
            });

    tray_icon_->setContextMenu(tray_menu_);
    updateTrayText(from_u8(strings::kTrayChecking));
    if (QSystemTrayIcon::isSystemTrayAvailable()) {
        tray_icon_->show();
    }
}

void MainWindow::bringToFront() {
#if defined(__linux__)
    refresh_x_server_time(windowHandle());
#endif
    showNormal();
    raise();
    activateWindow();
}

void MainWindow::updateTrayText(const QString& text) {
    if (tray_icon_ == nullptr) {
        return;
    }
    tray_icon_->setToolTip(text);
    if (tray_state_action_ != nullptr) {
        tray_state_action_->setText(text);
    }
}

void MainWindow::updateHeaderPills(const QString& engine_text,
                                   const QString& engine_tone,
                                   const QString& rules_text,
                                   const QString& rules_tone_val) {
    if (header_engine_pill_ != nullptr) {
        header_engine_pill_->setText(engine_text);
        set_widget_tone(header_engine_pill_, engine_tone);
    }
    if (header_rules_pill_ != nullptr) {
        header_rules_pill_->setText(rules_text);
        set_widget_tone(header_rules_pill_, rules_tone_val);
    }
}

void MainWindow::updateSelectedFilePreview(const QString& raw_path) {
    const QString trimmed = raw_path.trimmed();
    if (trimmed.isEmpty()) {
        selected_file_strip_->hide();
        selected_file_name_label_->clear();
        selected_file_meta_label_->clear();
        return;
    }

    const QString basename = sanitize_untrusted_text(extract_basename_string(trimmed), 160);
    const QString type_label = infer_file_type_from_name(basename);
    selected_file_name_label_->setText(from_u8(strings::kScanSelectedFilePrefix) + basename);
    selected_file_meta_label_->setText(from_u8(strings::kScanSelectedTypePrefix) + type_label +
                                       QStringLiteral("  |  ") +
                                       from_u8(strings::kScanSelectedSizePending));
    selected_file_strip_->show();
}

void MainWindow::appendSessionActivity(const QString& timestamp,
                                       const QString& filename,
                                       const QString& verdict,
                                       const QString& score_text,
                                       const QString& duration_text,
                                       const QString& tone) {
    if (activity_table_ == nullptr) {
        return;
    }
    activity_table_->insertRow(0);

    auto* time_item = new QTableWidgetItem(timestamp);
    auto* file_item = new QTableWidgetItem(filename);
    auto* verdict_item = new QTableWidgetItem(verdict);
    verdict_item->setForeground(verdict_cell_color(tone));
    QFont vfont = verdict_item->font();
    vfont.setBold(true);
    verdict_item->setFont(vfont);

    auto* score_item = new QTableWidgetItem(score_text);
    score_item->setTextAlignment(Qt::AlignCenter);
    auto* dur_item = new QTableWidgetItem(duration_text);
    dur_item->setTextAlignment(Qt::AlignRight | Qt::AlignVCenter);

    activity_table_->setItem(0, 0, time_item);
    activity_table_->setItem(0, 1, file_item);
    activity_table_->setItem(0, 2, verdict_item);
    activity_table_->setItem(0, 3, score_item);
    activity_table_->setItem(0, 4, dur_item);

    // Cap session activity table at 25 most recent scans.
    while (activity_table_->rowCount() > 25) {
        activity_table_->removeRow(activity_table_->rowCount() - 1);
    }

    activity_empty_label_->hide();
    activity_table_->show();

    const int n = activity_table_->rowCount();
    activity_card_->setBadgeText(QString::number(n) +
                                 (n == 1 ? QStringLiteral(" scan") : QStringLiteral(" scans")));
}

void MainWindow::setScanInProgress(bool active, const QString& path) {
    if (drop_zone_ != nullptr) {
        drop_zone_->setScanning(active);
    }
    if (active) {
        scan_progress_file_label_->setText(sanitize_untrusted_text(path, 160));
        scan_progress_stage_label_->setText(from_u8(strings::kScanProgressStage));
        scan_progress_box_->show();
        scan_submit_button_->setEnabled(false);
        scan_choose_button_->setEnabled(false);
        scan_clear_button_->setEnabled(false);
    } else {
        scan_progress_box_->hide();
        scan_submit_button_->setEnabled(true);
        scan_choose_button_->setEnabled(true);
        scan_clear_button_->setEnabled(true);
    }
}

void MainWindow::setQuarantineExpanded(bool expanded) {
    if (expanded) {
        refreshQuarantine();
    }
}

void MainWindow::setTrustedExpanded(bool expanded) {
    if (expanded) {
        refreshTrusted();
    }
}

void MainWindow::setAboutExpanded(bool /*expanded*/) {
    // About & Limits is always visible in the right contextual column.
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
    const QString path = scan_path_edit_->text().trimmed();
    if (path.isEmpty()) {
        clearScanResult();
        scan_notice_label_->setText(from_u8(strings::kScanEmptyPath));
        scan_notice_label_->show();
        return;
    }

    clearScanResult();
    scan_empty_box_->hide();
    scan_notice_label_->hide();
    setScanInProgress(true, path);
    // Path text ONLY: the UI never opens, reads, or stats the selected file (T-5).
    client_.requestScan(path);
}

void MainWindow::clearScanWorkspace() {
    scan_path_edit_->clear();
    updateSelectedFilePreview({});
    clearScanResult();
    scan_notice_label_->clear();
    scan_notice_label_->hide();
    scan_empty_box_->show();
}

void MainWindow::quitProgram() {
    explicit_quit_ = true;
    emit quitRequested();
    QCoreApplication::quit();
}

void MainWindow::closeEvent(QCloseEvent* event) {
    saveWindowGeometry();
    if (!explicit_quit_ && tray_icon_ != nullptr) {
        hide();
        event->ignore();
        return;
    }
    explicit_quit_ = true;
    emit quitRequested();
    event->accept();
    QCoreApplication::quit();
}

void MainWindow::clearStateDetails() {
    service_version_label_->clear();
    engine_state_label_->clear();
    folder_watching_label_->clear();
    rules_state_label_->clear();
    state_details_box_->hide();
}

void MainWindow::clearScanResult() {
    scan_subject_label_->clear();
    scan_location_label_->clear();
    scan_size_label_->clear();
    scan_duration_label_->clear();
    scan_duration_label_->hide();
    scan_timestamp_label_->clear();
    scan_sha256_label_->clear();
    scan_state_label_->clear();
    scan_state_note_label_->clear();
    scan_state_note_label_->hide();
    scan_reason_label_->clear();
    scan_reason_label_->hide();
    scan_verdict_label_->clear();
    scan_verdict_label_->hide();
    scan_score_label_->clear();
    scan_score_label_->hide();
    scan_engine_version_label_->clear();
    scan_profile_label_->clear();
    scan_rules_state_label_->clear();
    scan_findings_table_->setRowCount(0);
    scan_findings_table_->hide();
    scan_no_findings_label_->hide();
    scan_quarantine_button_->hide();
    last_scanned_path_.clear();
    last_scanned_sha256_.clear();
    last_scanned_verdict_.clear();
    last_scanned_score_ = 0;
    scan_result_box_->hide();
}

bool MainWindow::tryStartSiblingService() {
    const QFileInfo self_info(QCoreApplication::applicationFilePath());
    const QDir app_dir = self_info.dir();
#ifdef _WIN32
    const QString svc_path = app_dir.filePath(QStringLiteral("mie-service.exe"));
#else
    const QString svc_path = app_dir.filePath(QStringLiteral("mie-service"));
#endif
    const QFileInfo svc_info(svc_path);
    if (!svc_info.exists() || !svc_info.isFile() || svc_info.isSymLink()) {
        return false;
    }

#ifdef _WIN32
    const std::wstring app_w = QDir::toNativeSeparators(svc_info.absoluteFilePath()).toStdWString();
    const std::wstring dir_w = QDir::toNativeSeparators(app_dir.absolutePath()).toStdWString();
    std::wstring cmd_w = L"\"" + app_w + L"\"";
    STARTUPINFOW si{};
    si.cb = sizeof(si);
    si.dwFlags = STARTF_USESHOWWINDOW;
    si.wShowWindow = SW_HIDE;
    PROCESS_INFORMATION pi{};
    const BOOL ok = ::CreateProcessW(
        app_w.c_str(),
        cmd_w.data(),
        nullptr,
        nullptr,
        FALSE,
        CREATE_NO_WINDOW | CREATE_NEW_PROCESS_GROUP,
        nullptr,
        dir_w.c_str(),
        &si,
        &pi);
    if (!ok) {
        return false;
    }
    ::CloseHandle(pi.hThread);
    ::CloseHandle(pi.hProcess);
    return true;
#else
    return QProcess::startDetached(svc_info.absoluteFilePath(), {}, app_dir.absolutePath());
#endif
}

void MainWindow::startBackgroundService() {
    if (!options_.endpoint_override.empty() || options_.connect_fn) {
        return;
    }
    if (tryStartSiblingService()) {
        state_notice_label_->setText(from_u8(strings::kStartingService));
        state_notice_label_->show();
        QTimer::singleShot(500, this, [this]() {
            refreshStatus();
            refreshQuarantine();
            refreshTrusted();
        });
        QTimer::singleShot(1600, this, [this]() {
            refreshStatus();
            refreshQuarantine();
            refreshTrusted();
        });
    }
}

void MainWindow::onStatusFinished(const StatusReply& reply) {
    const QString now_hms = QDateTime::currentDateTime().toString(QStringLiteral("HH:mm:ss"));
    if (header_refresh_time_ != nullptr) {
        header_refresh_time_->setText(now_hms);
    }
    if (last_refresh_label_ != nullptr) {
        last_refresh_label_->setText(from_u8(strings::kLabelLastRefreshPrefix) + now_hms);
    }

    const bool can_launch_local_service =
        options_.auto_start_service && options_.endpoint_override.empty() && !options_.connect_fn;

    if (reply.channel != ChannelState::Ok) {
        clearStateDetails();
        const QString msg = channel_error_sentence(reply.channel);
        state_notice_label_->setText(msg);
        state_notice_label_->show();

        updateHeaderPills(from_u8(strings::kHeaderEngineOffline),
                          QStringLiteral("danger"),
                          from_u8(strings::kRulesOff),
                          QStringLiteral("danger"));

        if (reply.channel == ChannelState::ServiceNotRunning) {
            updateTrayText(from_u8(strings::kTrayServiceNotRunning));
            if (can_launch_local_service) {
                if (state_start_service_button_ != nullptr) {
                    state_start_service_button_->show();
                }
                if (!service_autostart_attempted_) {
                    service_autostart_attempted_ = true;
                    startBackgroundService();
                }
            }
        } else if (reply.channel == ChannelState::HeldByOtherAccount) {
            if (state_start_service_button_ != nullptr) {
                state_start_service_button_->hide();
            }
            updateTrayText(from_u8(strings::kHeldByOtherAccount));
        } else {
            if (state_start_service_button_ != nullptr) {
                state_start_service_button_->hide();
            }
            updateTrayText(from_u8(strings::kTrayBadAnswer));
        }
        emit statusApplied();
        return;
    }

    if (state_start_service_button_ != nullptr) {
        state_start_service_button_->hide();
    }

    const QString version = sanitize_untrusted_text(reply.status.version, 128);
    if (header_version_pill_ != nullptr && !version.isEmpty()) {
        header_version_pill_->setText(QStringLiteral("V") + version);
    }
    const QString engine = sanitize_untrusted_text(reply.status.engine, 128);
    const QString watching = reply.status.monitoring ? from_u8(strings::kFolderWatchingOn)
                                                     : from_u8(strings::kFolderWatchingOff);
    const QString rules = rules_state_text(reply.status.rules);

    service_version_label_->setText(from_u8(strings::kLabelServiceVersionPrefix) + version);
    engine_state_label_->setText(from_u8(strings::kLabelEngineStatePrefix) + engine);
    folder_watching_label_->setText(watching);
    rules_state_label_->setText(rules);
    state_details_box_->show();

    const QString engine_tone =
        reply.status.engine == "ready"
            ? QStringLiteral("ok")
            : (reply.status.engine == "starting" ? QStringLiteral("warn") : QStringLiteral("danger"));

    updateHeaderPills(QStringLiteral("Engine: ") + engine,
                      engine_tone,
                      rules,
                      rules_tone(reply.status.rules));

    if (reply.status.engine == "starting" && options_.refresh_interval_ms > 0) {
        QTimer::singleShot(600, this, &MainWindow::refreshStatus);
    }

    if (reply.status.engine == "absent") {
        state_notice_label_->setText(from_u8(strings::kEngineAbsentNotice));
        state_notice_label_->show();
    } else {
        state_notice_label_->clear();
        state_notice_label_->hide();
    }

    const QString tray_line = from_u8(strings::kTrayPrefix) + watching +
                              from_u8(strings::kTrayJoiner) + rules;
    updateTrayText(tray_line);
    emit statusApplied();
}

void MainWindow::onScanFinished(const ScanReply& reply) {
    setScanInProgress(false);

    if (reply.kind != ScanReplyKind::Result) {
        clearScanResult();
        switch (reply.kind) {
            case ScanReplyKind::NotAvailableInBuild:
                scan_notice_label_->setText(from_u8(strings::kNotAvailableInBuild));
                break;
            case ScanReplyKind::ServiceNotRunning:
                scan_notice_label_->setText(from_u8(strings::kServiceNotRunning));
                break;
            case ScanReplyKind::HeldByOtherAccount:
                scan_notice_label_->setText(from_u8(strings::kHeldByOtherAccount));
                break;
            case ScanReplyKind::BadServiceAnswer:
                scan_notice_label_->setText(from_u8(strings::kBadServiceAnswer));
                break;
            case ScanReplyKind::Result:
                break;
        }
        scan_notice_label_->show();
        emit scanApplied();
        return;
    }

    const mie::ScanResult& r = reply.result;
    scan_notice_label_->clear();
    scan_notice_label_->hide();
    scan_empty_box_->hide();
    selected_file_strip_->hide();

    const QString subject_display = sanitize_untrusted_text(r.subject.display_name, 512);
    const QString location_display = sanitize_untrusted_text(scan_path_edit_->text().trimmed(), 512);
    const QString sha_display = sanitize_untrusted_text(
        r.hashes.sha256.empty() ? r.subject.sha256 : r.hashes.sha256, 128);
    const QString now_ts = QDateTime::currentDateTime().toString(QStringLiteral("yyyy-MM-dd HH:mm:ss"));
    const QString short_time = QDateTime::currentDateTime().toString(QStringLiteral("HH:mm:ss"));

    scan_subject_label_->setText(from_u8(strings::kScanSubjectPrefix) + subject_display);
    scan_location_label_->setText(from_u8(strings::kScanLocationPrefix) + location_display);
    scan_size_label_->setText(from_u8(strings::kScanSizePrefix) + format_byte_size(r.size));
    if (reply.duration_ms.has_value()) {
        scan_duration_label_->setText(from_u8(strings::kScanDurationPrefix) +
                                      format_duration_ms(*reply.duration_ms));
        scan_duration_label_->show();
    } else {
        scan_duration_label_->clear();
        scan_duration_label_->hide();
    }
    scan_timestamp_label_->setText(from_u8(strings::kScanTimestampPrefix) + now_ts);
    scan_sha256_label_->setText(from_u8(strings::kScanSha256Prefix) + sha_display);
    scan_state_label_->setText(from_u8(strings::kScanStatePrefix) + scan_state_wire_text(r.state));

    QString activity_verdict = scan_state_wire_text(r.state);
    QString activity_score = QStringLiteral("--");
    QString tone = QStringLiteral("error");

    // Incomplete or unscanned files must never be presented as clean (T-4 / T-14).
    if (r.state == mie::ScanState::Scanned) {
        scan_state_note_label_->clear();
        scan_state_note_label_->hide();
        const QString verdict_text =
            r.verdict.empty() ? from_u8(strings::kScanNoVerdict)
                              : sanitize_untrusted_text(r.verdict, 128);
        scan_verdict_label_->setText(from_u8(strings::kScanVerdictPrefix) + verdict_text);
        scan_verdict_label_->show();
        scan_score_label_->setText(from_u8(strings::kScanScorePrefix) + QString::number(r.score));
        scan_score_label_->show();

        tone = verdict_tone(r.state, verdict_text);
        activity_verdict = verdict_text;
        activity_score = QString::number(r.score);
        set_widget_tone(scan_result_box_, tone);
        set_widget_tone(scan_verdict_label_, tone);
    } else if (r.state == mie::ScanState::NotFullyScanned) {
        scan_state_note_label_->setText(from_u8(strings::kScanStateNotFullyNote));
        scan_state_note_label_->show();
        const QString verdict_raw = sanitize_untrusted_text(r.verdict, 128);
        if (!verdict_raw.isEmpty() && verdict_raw.compare(QStringLiteral("CLEAN"), Qt::CaseInsensitive) != 0) {
            scan_verdict_label_->setText(from_u8(strings::kScanVerdictPrefix) + verdict_raw);
            scan_verdict_label_->show();
            activity_verdict = verdict_raw;
        } else {
            scan_verdict_label_->clear();
            scan_verdict_label_->hide();
            activity_verdict = QStringLiteral("INCOMPLETE");
        }
        scan_score_label_->setText(from_u8(strings::kScanScorePrefix) + QString::number(r.score));
        scan_score_label_->show();
        activity_score = QString::number(r.score);

        set_widget_tone(scan_result_box_, QStringLiteral("error"));
        set_widget_tone(scan_verdict_label_, QStringLiteral("error"));
    } else {
        scan_state_note_label_->setText(from_u8(strings::kScanStateNotScannedNote));
        scan_state_note_label_->show();
        scan_verdict_label_->clear();
        scan_verdict_label_->hide();
        scan_score_label_->clear();
        scan_score_label_->hide();
        activity_verdict = QStringLiteral("NOT SCANNED");

        set_widget_tone(scan_result_box_, QStringLiteral("error"));
        set_widget_tone(scan_verdict_label_, QStringLiteral("error"));
    }

    if (!r.reason.empty()) {
        scan_reason_label_->setText(from_u8(strings::kScanReasonPrefix) +
                                    sanitize_untrusted_text(r.reason, 512));
        scan_reason_label_->show();
    } else {
        scan_reason_label_->clear();
        scan_reason_label_->hide();
    }

    // Always display producer metadata: engine version, profile, and rule-set state.
    scan_engine_version_label_->setText(from_u8(strings::kScanEngineVersionPrefix) +
                                        sanitize_untrusted_text(r.engine_version, 128));
    scan_profile_label_->setText(from_u8(strings::kScanProfilePrefix) +
                                 sanitize_untrusted_text(r.profile, 128));
    scan_rules_state_label_->setText(from_u8(strings::kScanRulesStatePrefix) +
                                     rules_state_short_text(r.rules_state));

    scan_findings_table_->setRowCount(0);
    if (r.findings.empty()) {
        scan_findings_table_->hide();
        scan_no_findings_label_->show();
    } else {
        scan_no_findings_label_->hide();
        scan_findings_table_->setRowCount(static_cast<int>(r.findings.size()));
        for (int row = 0; row < static_cast<int>(r.findings.size()); ++row) {
            const mie::Finding& f = r.findings[static_cast<std::size_t>(row)];
            scan_findings_table_->setItem(
                row, 0, new QTableWidgetItem(sanitize_untrusted_text(f.category, 128)));
            scan_findings_table_->setItem(
                row, 1, new QTableWidgetItem(sanitize_untrusted_text(f.family, 128)));

            auto* weight_item = new QTableWidgetItem(QString::number(f.weight));
            weight_item->setTextAlignment(Qt::AlignCenter);
            if (f.weight >= 40) {
                weight_item->setForeground(QColor(QStringLiteral("#B42336")));
            } else if (f.weight >= 15) {
                weight_item->setForeground(QColor(QStringLiteral("#966107")));
            }
            scan_findings_table_->setItem(row, 2, weight_item);

            auto* floor_item =
                new QTableWidgetItem(f.floor ? from_u8(strings::kFloorYes) : from_u8(strings::kFloorNo));
            floor_item->setTextAlignment(Qt::AlignCenter);
            scan_findings_table_->setItem(row, 3, floor_item);

            scan_findings_table_->setItem(
                row, 4, new QTableWidgetItem(sanitize_untrusted_text(f.description, 512)));
        }
        scan_findings_table_->show();
    }

    last_scanned_path_ = scan_path_edit_->text().trimmed();
    last_scanned_sha256_ = sha_display;
    last_scanned_verdict_ = sanitize_untrusted_text(r.verdict, 128);
    last_scanned_score_ = r.score;
    const bool can_quarantine = !last_scanned_path_.isEmpty() && r.state != mie::ScanState::NotScanned;
    scan_quarantine_button_->setVisible(can_quarantine);

    // Record genuine scan into Session Activity
    const QString duration_str =
        reply.duration_ms.has_value() ? format_duration_ms(*reply.duration_ms) : QStringLiteral("--");
    appendSessionActivity(short_time, subject_display, activity_verdict, activity_score, duration_str, tone);

    scan_result_box_->show();
    emit scanApplied();
}

void MainWindow::onQuarantineFinished(const QuarantineListReply& reply) {
    if (reply.kind == QuarantineListReplyKind::Items) {
        quarantine_controls_box_->show();
        quarantine_table_->setRowCount(static_cast<int>(reply.items.size()));
        for (int row = 0; row < static_cast<int>(reply.items.size()); ++row) {
            const QuarantineItemData& item = reply.items[static_cast<std::size_t>(row)];
            const QString id_text = sanitize_untrusted_text(item.id, 128);
            const QString path_text = sanitize_untrusted_text(item.original_path, 512);
            const QString verdict_text = sanitize_untrusted_text(item.verdict, 128);
            const QString sha_text = sanitize_untrusted_text(item.sha256, 128);
            const QString time_text = sanitize_untrusted_text(item.quarantined_at, 64);

            auto* id_cell = new QTableWidgetItem(id_text);
            auto* path_cell = new QTableWidgetItem(path_text);
            path_cell->setToolTip(QStringLiteral("ID: ") + id_text + QStringLiteral("\nPath: ") +
                                  path_text + QStringLiteral("\nSHA-256: ") + sha_text +
                                  QStringLiteral("\nQuarantined: ") + time_text);

            auto* verdict_cell = new QTableWidgetItem(verdict_text);
            verdict_cell->setForeground(verdict_cell_color(verdict_tone(mie::ScanState::Scanned, verdict_text)));
            QFont vf = verdict_cell->font();
            vf.setBold(true);
            verdict_cell->setFont(vf);

            auto* score_cell = new QTableWidgetItem(QString::number(item.score));
            score_cell->setTextAlignment(Qt::AlignCenter);

            QString short_time = time_text;
            if (short_time.size() >= 16 && short_time.at(10) == QLatin1Char('T')) {
                short_time = short_time.left(10) + QLatin1Char(' ') + short_time.mid(11, 5);
            }
            auto* time_cell = new QTableWidgetItem(short_time);
            time_cell->setToolTip(time_text);

            quarantine_table_->setItem(row, 0, id_cell);
            quarantine_table_->setItem(row, 1, path_cell);
            quarantine_table_->setItem(row, 2, verdict_cell);
            quarantine_table_->setItem(row, 3, score_cell);
            quarantine_table_->setItem(row, 4, new QTableWidgetItem(sha_text));
            quarantine_table_->setItem(row, 5, time_cell);
        }

        const int count = static_cast<int>(reply.items.size());
        quarantine_card_->setBadgeText(QString::number(count) +
                                       (count == 1 ? QStringLiteral(" item") : QStringLiteral(" items")));
        if (reply.items.empty()) {
            quarantine_notice_label_->setText(from_u8(strings::kQuarantineEmpty));
            quarantine_notice_label_->show();
        } else {
            quarantine_notice_label_->clear();
            quarantine_notice_label_->hide();
        }
        onQuarantineSelectionChanged();
        emit quarantineApplied();
        return;
    }

    quarantine_table_->setRowCount(0);
    quarantine_controls_box_->hide();
    quarantine_card_->setBadgeText(QStringLiteral("--"));
    switch (reply.kind) {
        case QuarantineListReplyKind::Refused:
            quarantine_notice_label_->setText(from_u8(strings::kQuarantineRefusedPrefix) +
                                              sanitize_untrusted_text(reply.detail, 256));
            break;
        case QuarantineListReplyKind::NotAvailableInBuild:
            quarantine_notice_label_->setText(from_u8(strings::kNotAvailableInBuild));
            break;
        case QuarantineListReplyKind::ServiceNotRunning:
            quarantine_notice_label_->setText(from_u8(strings::kServiceNotRunning));
            break;
        case QuarantineListReplyKind::HeldByOtherAccount:
            quarantine_notice_label_->setText(from_u8(strings::kHeldByOtherAccount));
            break;
        case QuarantineListReplyKind::BadServiceAnswer:
            quarantine_notice_label_->setText(from_u8(strings::kBadServiceAnswer));
            break;
        case QuarantineListReplyKind::Items:
            break;
    }
    quarantine_notice_label_->show();
    emit quarantineApplied();
}

void MainWindow::onQuarantineActionFinished(const QuarantineActionReply& reply) {
    QString msg;
    switch (reply.kind) {
        case QuarantineActionReplyKind::Ok:
            if (reply.action == QuarantineActionKind::Add) {
                msg = from_u8(strings::kQuarantineAddedPrefix) + sanitize_untrusted_text(reply.detail, 128);
                scan_notice_label_->setText(msg);
                scan_notice_label_->show();
                scan_quarantine_button_->hide();
            } else if (reply.action == QuarantineActionKind::Restore) {
                msg = from_u8(strings::kQuarantineRestoredPrefix) + sanitize_untrusted_text(reply.detail, 512);
            } else {
                msg = from_u8(strings::kQuarantineDeleted);
            }
            quarantine_notice_label_->setText(msg);
            quarantine_notice_label_->show();
            refreshQuarantine();
            break;
        case QuarantineActionReplyKind::Refused:
            msg = from_u8(strings::kQuarantineRefusedPrefix) + sanitize_untrusted_text(reply.detail, 256);
            if (reply.action == QuarantineActionKind::Add) {
                scan_notice_label_->setText(msg);
                scan_notice_label_->show();
            }
            quarantine_notice_label_->setText(msg);
            quarantine_notice_label_->show();
            break;
        case QuarantineActionReplyKind::NotAvailableInBuild:
            msg = from_u8(strings::kNotAvailableInBuild);
            quarantine_notice_label_->setText(msg);
            quarantine_notice_label_->show();
            break;
        case QuarantineActionReplyKind::ServiceNotRunning:
            msg = from_u8(strings::kServiceNotRunning);
            quarantine_notice_label_->setText(msg);
            quarantine_notice_label_->show();
            break;
        case QuarantineActionReplyKind::HeldByOtherAccount:
            msg = from_u8(strings::kHeldByOtherAccount);
            quarantine_notice_label_->setText(msg);
            quarantine_notice_label_->show();
            break;
        case QuarantineActionReplyKind::BadServiceAnswer:
            msg = from_u8(strings::kBadServiceAnswer);
            quarantine_notice_label_->setText(msg);
            quarantine_notice_label_->show();
            break;
    }
    emit quarantineActionApplied();
}

void MainWindow::onTrustedFinished(const ReservedOpReply& reply) {
    trusted_controls_box_->hide();
    switch (reply.kind) {
        case ReservedOpReplyKind::NotAvailableInBuild:
            trusted_notice_label_->setText(from_u8(strings::kNotAvailableInBuild));
            break;
        case ReservedOpReplyKind::ServiceNotRunning:
            trusted_notice_label_->setText(from_u8(strings::kServiceNotRunning));
            break;
        case ReservedOpReplyKind::HeldByOtherAccount:
            trusted_notice_label_->setText(from_u8(strings::kHeldByOtherAccount));
            break;
        case ReservedOpReplyKind::BadServiceAnswer:
            trusted_notice_label_->setText(from_u8(strings::kBadServiceAnswer));
            break;
    }
    trusted_notice_label_->show();
    emit trustedApplied();
}

bool MainWindow::askConfirmation(const QString& title, const QString& prompt) {
    if (options_.confirm_fn) {
        return options_.confirm_fn(title, prompt);
    }
    return QMessageBox::question(this, title, prompt, QMessageBox::Yes | QMessageBox::No,
                                 QMessageBox::No) == QMessageBox::Yes;
}

QString MainWindow::selectedQuarantineId() const {
    if (quarantine_table_ == nullptr) {
        return {};
    }
    const int row = quarantine_table_->currentRow();
    if (row < 0 || row >= quarantine_table_->rowCount()) {
        return {};
    }
    const QTableWidgetItem* item = quarantine_table_->item(row, 0);
    return item != nullptr ? item->text().trimmed() : QString{};
}

void MainWindow::onQuarantineSelectionChanged() {
    const bool has_selection = !selectedQuarantineId().isEmpty();
    if (quarantine_restore_button_ != nullptr) {
        quarantine_restore_button_->setEnabled(has_selection);
    }
    if (quarantine_delete_button_ != nullptr) {
        quarantine_delete_button_->setEnabled(has_selection);
    }
}

void MainWindow::onQuarantineScannedFile() {
    if (last_scanned_path_.isEmpty()) {
        return;
    }
    const QString prompt = from_u8(strings::kQuarantineConfirmAdd) + QStringLiteral("\n\n") +
                           sanitize_untrusted_text(last_scanned_path_, 256);
    if (!askConfirmation(from_u8(strings::kQuarantineConfirmTitle), prompt)) {
        return;
    }
    client_.requestQuarantineAdd(last_scanned_path_, last_scanned_sha256_,
                                 last_scanned_verdict_, last_scanned_score_);
}

void MainWindow::onRestoreSelectedQuarantine() {
    const QString id = selectedQuarantineId();
    if (id.isEmpty()) {
        return;
    }
    if (!askConfirmation(from_u8(strings::kQuarantineConfirmTitle),
                         from_u8(strings::kQuarantineConfirmRestore))) {
        return;
    }
    client_.requestQuarantineRestore(id);
}

void MainWindow::onDeleteSelectedQuarantine() {
    const QString id = selectedQuarantineId();
    if (id.isEmpty()) {
        return;
    }
    if (!askConfirmation(from_u8(strings::kQuarantineConfirmTitle),
                         from_u8(strings::kQuarantineConfirmDelete))) {
        return;
    }
    client_.requestQuarantineDelete(id);
}

void MainWindow::onChooseScanFile() {
    const QString chosen = QFileDialog::getOpenFileName(
        this, from_u8(strings::kScanDialogTitle), QString{}, QString{}, nullptr,
        QFileDialog::DontResolveSymlinks | QFileDialog::ReadOnly);
    if (!chosen.isEmpty()) {
        scan_path_edit_->setText(QDir::toNativeSeparators(chosen));
    }
}

void MainWindow::onFilePathDropped(const QString& path) {
    if (!path.isEmpty()) {
        scan_path_edit_->setText(path);
    }
}

void MainWindow::onScanPathTextChanged(const QString& text) {
    updateSelectedFilePreview(text);
}

void MainWindow::onOpenLicenceTexts() {
    const QString dir = resolve_licence_directory(options_.licence_dir_override);
    if (dir.isEmpty()) {
        licence_status_label_->setText(from_u8(strings::kLicenceNotInstalled));
        licence_status_label_->show();
        return;
    }
    if (QDesktopServices::openUrl(QUrl::fromLocalFile(dir))) {
        licence_status_label_->setText(from_u8(strings::kLicenceOpened));
    } else {
        licence_status_label_->setText(from_u8(strings::kLicenceNotInstalled));
    }
    licence_status_label_->show();
}

void MainWindow::loadWindowGeometry() {
    if (!options_.persist_geometry) {
        return;
    }
    QSettings settings(from_u8(strings::kSettingsOrg), from_u8(strings::kSettingsApp));
    const QByteArray geometry = settings.value(QStringLiteral("window/geometry")).toByteArray();
    if (!geometry.isEmpty()) {
        restoreGeometry(geometry);
    }
}

void MainWindow::saveWindowGeometry() const {
    if (!options_.persist_geometry) {
        return;
    }
    QSettings settings(from_u8(strings::kSettingsOrg), from_u8(strings::kSettingsApp));
    settings.setValue(QStringLiteral("window/geometry"), saveGeometry());
}

QString MainWindow::visibleStateSummaryText() const {
    QStringList parts;
    if (!state_notice_label_->isHidden() && !state_notice_label_->text().isEmpty()) {
        parts << state_notice_label_->text();
    }
    if (!state_details_box_->isHidden()) {
        parts << service_version_label_->text()
              << engine_state_label_->text()
              << folder_watching_label_->text()
              << rules_state_label_->text();
    }
    return parts.join(QLatin1Char('\n'));
}

QString MainWindow::visibleScanPageText() const {
    QStringList parts;
    if (!scan_notice_label_->isHidden() && !scan_notice_label_->text().isEmpty()) {
        parts << scan_notice_label_->text();
    }
    if (!scan_result_box_->isHidden()) {
        for (QLabel* lbl : {scan_subject_label_, scan_location_label_, scan_size_label_,
                            scan_duration_label_, scan_timestamp_label_, scan_sha256_label_,
                            scan_state_label_, scan_state_note_label_, scan_reason_label_,
                            scan_verdict_label_, scan_score_label_, scan_engine_version_label_,
                            scan_profile_label_, scan_rules_state_label_, scan_no_findings_label_}) {
            if (!lbl->isHidden() && !lbl->text().isEmpty()) {
                parts << lbl->text();
            }
        }
        if (!scan_findings_table_->isHidden()) {
            for (int r = 0; r < scan_findings_table_->rowCount(); ++r) {
                QStringList cols;
                for (int c = 0; c < scan_findings_table_->columnCount(); ++c) {
                    const QTableWidgetItem* it = scan_findings_table_->item(r, c);
                    cols << (it != nullptr ? it->text() : QString{});
                }
                parts << cols.join(QStringLiteral(" | "));
            }
        }
    }
    return parts.join(QLatin1Char('\n'));
}

QString MainWindow::visibleQuarantinePageText() const {
    QStringList parts;
    if (!quarantine_notice_label_->isHidden() && !quarantine_notice_label_->text().isEmpty()) {
        parts << quarantine_notice_label_->text();
    }
    if (!quarantine_controls_box_->isHidden() && quarantine_table_ != nullptr) {
        for (int r = 0; r < quarantine_table_->rowCount(); ++r) {
            QStringList cols;
            for (int c = 0; c < quarantine_table_->columnCount(); ++c) {
                const QTableWidgetItem* it = quarantine_table_->item(r, c);
                cols << (it != nullptr ? it->text() : QString{});
            }
            parts << cols.join(QStringLiteral(" | "));
        }
    }
    return parts.join(QLatin1Char('\n'));
}

QString MainWindow::visibleTrustedPageText() const {
    return trusted_notice_label_->isHidden() ? QString{} : trusted_notice_label_->text();
}

QString MainWindow::visibleAboutPageText() const {
    QStringList parts;
    parts << from_u8(strings::kAboutHeading)
          << about_accounts_label_->text()
          << about_scope_label_->text()
          << about_preview_label_->text()
          << about_licence_label_->text();
    if (!licence_status_label_->isHidden() && !licence_status_label_->text().isEmpty()) {
        parts << licence_status_label_->text();
    }
    return parts.join(QLatin1Char('\n'));
}

QString MainWindow::trayTooltipText() const {
    return tray_icon_ != nullptr ? tray_icon_->toolTip() : QString{};
}

}  // namespace mie::ui
