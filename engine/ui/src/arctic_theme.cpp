#include "arctic_theme.hpp"

#include <algorithm>

#include <QImageReader>
#include <QPainter>
#include <QPainterPath>
#include <QPen>
#include <QRadialGradient>

static void init_mie_ui_resources() {
    Q_INIT_RESOURCE(resources);
}

namespace mie::ui {

QImage load_original_dexmond_favicon() {
    static const QImage cached = []() {
        init_mie_ui_resources();
        QImageReader reader(QStringLiteral(":/assets/favicon.jpeg"));
        reader.setDecideFormatFromContent(true);
        QImage img = reader.read();
        if (img.isNull()) {
            img.load(QStringLiteral(":/assets/favicon.jpeg"));
        }
        return img;
    }();
    return cached;
}

QImage load_splash_artwork() {
    static const QImage cached = []() {
        init_mie_ui_resources();
        QImageReader reader(QStringLiteral(":/assets/mie_splash.png"));
        reader.setDecideFormatFromContent(true);
        QImage img = reader.read();
        if (img.isNull()) {
            img.load(QStringLiteral(":/assets/mie_splash.png"));
        }
        return img;
    }();
    return cached;
}

QPixmap make_dexmond_logo_pixmap(int size) {
    const int px = size < 16 ? 16 : size;
    const QImage original = load_original_dexmond_favicon();
    if (original.isNull()) {
        return {};
    }
    const QImage scaled =
        original.scaled(px, px, Qt::KeepAspectRatio, Qt::SmoothTransformation);
    return QPixmap::fromImage(scaled);
}

QIcon make_program_icon() {
    QIcon icon;
    const QImage original = load_original_dexmond_favicon();
    if (original.isNull()) {
        return icon;
    }
    for (const int sz : {16, 24, 32, 48, 64, 128}) {
        icon.addPixmap(QPixmap::fromImage(
            original.scaled(sz, sz, Qt::KeepAspectRatio, Qt::SmoothTransformation)));
    }
    return icon;
}

QPixmap make_drop_reticle_pixmap(int size) {
    const int px = size < 24 ? 24 : size;
    QPixmap pixmap(px, px);
    pixmap.fill(Qt::transparent);

    QPainter p(&pixmap);
    p.setRenderHint(QPainter::Antialiasing, true);

    const qreal s = static_cast<qreal>(px);
    const qreal pad = s * 0.11;
    const qreal corner = s * 0.24;

    // Soft electric cyan inner bloom
    QRadialGradient bloom(QPointF(s * 0.5, s * 0.5), s * 0.48);
    bloom.setColorAt(0.0, QColor(0, 238, 255, 78));
    bloom.setColorAt(1.0, QColor(0, 238, 255, 0));
    p.setPen(Qt::NoPen);
    p.setBrush(bloom);
    p.drawEllipse(QPointF(s * 0.5, s * 0.5), s * 0.46, s * 0.46);

    // Neon Cyan HUD corner brackets
    QPen cyan_pen(QColor(QStringLiteral("#00E0FF")), std::max<qreal>(1.8, s * 0.06), Qt::SolidLine,
                  Qt::RoundCap, Qt::RoundJoin);
    p.setPen(cyan_pen);
    p.drawLine(QPointF(pad, pad + corner), QPointF(pad, pad));
    p.drawLine(QPointF(pad, pad), QPointF(pad + corner, pad));
    p.drawLine(QPointF(s - pad - corner, pad), QPointF(s - pad, pad));
    p.drawLine(QPointF(s - pad, pad), QPointF(s - pad, pad + corner));
    p.drawLine(QPointF(pad, s - pad - corner), QPointF(pad, s - pad));
    p.drawLine(QPointF(pad, s - pad), QPointF(pad + corner, s - pad));
    p.drawLine(QPointF(s - pad - corner, s - pad), QPointF(s - pad, s - pad));
    p.drawLine(QPointF(s - pad, s - pad - corner), QPointF(s - pad, s - pad));

    // Frosted glass document silhouette
    const qreal dx1 = s * 0.34;
    const qreal dx2 = s * 0.66;
    const qreal dy1 = s * 0.24;
    const qreal dy2 = s * 0.76;
    const qreal fold = s * 0.11;
    QPainterPath doc;
    doc.moveTo(dx1, dy1);
    doc.lineTo(dx2 - fold, dy1);
    doc.lineTo(dx2, dy1 + fold);
    doc.lineTo(dx2, dy2);
    doc.lineTo(dx1, dy2);
    doc.closeSubpath();

    p.setPen(QPen(QColor(QStringLiteral("#0A314F")), std::max<qreal>(1.4, s * 0.048), Qt::SolidLine,
                  Qt::RoundCap, Qt::RoundJoin));
    p.setBrush(QColor(255, 255, 255, 232));
    p.drawPath(doc);

    // Neon electric cyan horizontal scan beam
    p.setPen(QPen(QColor(QStringLiteral("#00EEFF")), std::max<qreal>(2.0, s * 0.062)));
    p.drawLine(QPointF(dx1 - s * 0.09, s * 0.53), QPointF(dx2 + s * 0.09, s * 0.53));

    p.end();
    return pixmap;
}

QPixmap make_idle_reticle_pixmap(int size) {
    const int px = size < 24 ? 24 : size;
    QPixmap pixmap(px, px);
    pixmap.fill(Qt::transparent);

    QPainter p(&pixmap);
    p.setRenderHint(QPainter::Antialiasing, true);

    const qreal s = static_cast<qreal>(px);
    const qreal c = s * 0.50;

    // Ambient neon cyan glass halo
    QRadialGradient halo(QPointF(c, c), s * 0.46);
    halo.setColorAt(0.0, QColor(0, 238, 255, 76));
    halo.setColorAt(0.6, QColor(0, 200, 245, 28));
    halo.setColorAt(1.0, QColor(0, 200, 245, 0));
    p.setPen(Qt::NoPen);
    p.setBrush(halo);
    p.drawEllipse(QPointF(c, c), s * 0.46, s * 0.46);

    // Outer frosted cyan ring
    p.setPen(QPen(QColor(0, 212, 248, 170), std::max<qreal>(1.5, s * 0.042)));
    p.setBrush(QColor(255, 255, 255, 210));
    p.drawEllipse(QPointF(c, c), s * 0.36, s * 0.36);

    // Inner bright neon reticle ring
    p.setPen(QPen(QColor(QStringLiteral("#00E5FF")), std::max<qreal>(1.7, s * 0.046)));
    p.setBrush(Qt::NoBrush);
    p.drawEllipse(QPointF(c, c), s * 0.19, s * 0.19);

    // Precision axis ticks
    p.drawLine(QPointF(c, s * 0.07), QPointF(c, s * 0.22));
    p.drawLine(QPointF(c, s * 0.78), QPointF(c, s * 0.93));
    p.drawLine(QPointF(s * 0.07, c), QPointF(s * 0.22, c));
    p.drawLine(QPointF(s * 0.78, c), QPointF(s * 0.93, c));

    // Center focus node
    p.setPen(Qt::NoPen);
    p.setBrush(QColor(QStringLiteral("#00C8F0")));
    p.drawEllipse(QPointF(c, c), s * 0.068, s * 0.068);

    p.end();
    return pixmap;
}

QString arctic_stylesheet() {
    return QStringLiteral(R"QSS(
/* ==========================================================================
   DEXMOND MIE V1.0 — ARCTIC NEON GLASS WORKSTATION
   Translucent icy frosted glass panels, luminous electric cyan borders and
   gradients, crisp deep-navy technical typography.
   ========================================================================== */

QMainWindow, QWidget#arcticRoot {
    background-color: #E2F5FF;
    color: #092138;
    font-family: "Inter", "Segoe UI", "Noto Sans", "Ubuntu", sans-serif;
    font-size: 12.5px;
}

QScrollArea#workspaceScroll, QScrollArea#workspaceScroll > QWidget > QWidget {
    background: transparent;
    border: none;
}

/* ---- Application Neon Glass Header Toolbar ---- */
QFrame#arcticHeader {
    background: transparent;
    border: none;
}

QLabel#headerLogoMedallion {
    background: qlineargradient(x1:0, y1:0, x2:1, y2:1,
                                stop:0 rgba(255, 255, 255, 245),
                                stop:1 rgba(220, 249, 255, 230));
    border: 1.5px solid #00DCFF;
    border-radius: 9px;
}

QLabel#headerBrand {
    color: #061D33;
    font-size: 15.5px;
    font-weight: 900;
    letter-spacing: 1.6px;
}

QLabel#headerSubtitle {
    color: #2A6382;
    font-size: 11px;
    font-weight: 600;
    letter-spacing: 0.4px;
}

QLabel#headerVersionPill {
    background: qlineargradient(x1:0, y1:0, x2:1, y2:0,
                                stop:0 rgba(0, 232, 255, 42),
                                stop:1 rgba(0, 180, 235, 26));
    color: #006B8F;
    border: 1.3px solid #00D8FF;
    border-radius: 6px;
    padding: 2px 9px;
    font-size: 11px;
    font-weight: 800;
    letter-spacing: 0.8px;
}

QLabel#headerStatusPill {
    background-color: rgba(255, 255, 255, 195);
    color: #10324E;
    border: 1.2px solid rgba(0, 200, 242, 130);
    border-radius: 7px;
    padding: 4px 11px;
    font-size: 11.5px;
    font-weight: 700;
}
QLabel#headerStatusPill[tone="ok"] {
    background: qlineargradient(x1:0, y1:0, x2:1, y2:0,
                                stop:0 rgba(218, 253, 241, 225),
                                stop:1 rgba(226, 252, 255, 225));
    color: #046C4E;
    border: 1.3px solid #00D992;
}
QLabel#headerStatusPill[tone="warn"] {
    background-color: rgba(255, 246, 222, 225);
    color: #8E5904;
    border: 1.3px solid #F2B12E;
}
QLabel#headerStatusPill[tone="danger"] {
    background-color: rgba(254, 232, 236, 225);
    color: #B41D32;
    border: 1.3px solid #F0485C;
}

QLabel#headerTimestamp {
    color: #366B8A;
    font-size: 11px;
    font-weight: 600;
}

/* ---- Translucent Neon Glass Workstation Cards ---- */
QFrame#workstationCard {
    background: transparent;
    border: none;
}

QFrame#workstationCardHeader {
    background: qlineargradient(x1:0, y1:0, x2:1, y2:0,
                                stop:0 rgba(224, 249, 255, 180),
                                stop:0.55 rgba(242, 252, 255, 155),
                                stop:1 rgba(224, 249, 255, 135));
    border: none;
    border-bottom: 1px solid rgba(0, 212, 248, 95);
    border-top-left-radius: 10px;
    border-top-right-radius: 10px;
}

QFrame#cardAccentBar {
    background: qlineargradient(x1:0, y1:0, x2:0, y2:1,
                                stop:0 #00F2FF,
                                stop:1 #00A6E0);
    border-radius: 2px;
}

QLabel#cardTitle {
    color: #08233C;
    font-size: 11.5px;
    font-weight: 800;
    letter-spacing: 1.15px;
}

QLabel#cardCountPill {
    background-color: rgba(0, 224, 255, 34);
    color: #006B8F;
    border: 1px solid #1AE0FF;
    border-radius: 6px;
    padding: 1px 8px;
    font-size: 10.5px;
    font-weight: 800;
}

/* ---- Dynamic Neon Glass Drop Zone ---- */
QFrame#dropZone {
    background: transparent;
    border: none;
}
QLabel#dropPrimary {
    color: #07223B;
    font-size: 13px;
    font-weight: 800;
    background: transparent;
}
QLabel#dropSecondary {
    color: #2B6280;
    font-size: 11.5px;
    font-weight: 500;
    background: transparent;
}

/* ---- Selected File Pre-Scan Glass Strip ---- */
QFrame#selectedFileStrip {
    background: qlineargradient(x1:0, y1:0, x2:1, y2:0,
                                stop:0 rgba(226, 250, 255, 210),
                                stop:1 rgba(255, 255, 255, 195));
    border: 1px solid rgba(0, 212, 248, 135);
    border-left: 3.5px solid #00E5FF;
    border-radius: 7px;
}
QLabel#selectedFileName {
    color: #07223B;
    font-size: 12px;
    font-weight: 800;
    background: transparent;
}
QLabel#selectedFileMeta {
    color: #2E6482;
    font-size: 11.5px;
    background: transparent;
}

/* ---- Frosted Glass Inputs ---- */
QLineEdit {
    background-color: rgba(255, 255, 255, 220);
    color: #07223B;
    border: 1.3px solid rgba(0, 198, 240, 130);
    border-radius: 7px;
    padding: 6px 11px;
    font-size: 12px;
    selection-background-color: #00E0FF;
    selection-color: #061D33;
}
QLineEdit:hover {
    border: 1.3px solid #00DCFF;
    background-color: rgba(255, 255, 255, 242);
}
QLineEdit:focus {
    border: 1.8px solid #00EEFF;
    background-color: #FFFFFF;
}

/* ---- Neon Glass Buttons ---- */
QPushButton {
    background: qlineargradient(x1:0, y1:0, x2:0, y2:1,
                                stop:0 rgba(255, 255, 255, 232),
                                stop:1 rgba(232, 249, 255, 215));
    color: #08233C;
    border: 1.2px solid rgba(0, 196, 238, 135);
    border-radius: 7px;
    padding: 6px 13px;
    font-weight: 700;
    font-size: 11.5px;
}
QPushButton:hover {
    background: qlineargradient(x1:0, y1:0, x2:0, y2:1,
                                stop:0 rgba(240, 253, 255, 248),
                                stop:1 rgba(210, 247, 255, 238));
    border: 1.4px solid #00E5FF;
    color: #041A2E;
}
QPushButton:pressed {
    background-color: rgba(190, 244, 255, 240);
    border: 1.5px solid #00C8F0;
}
QPushButton:focus {
    border: 1.6px solid #00EEFF;
}
QPushButton:disabled {
    background-color: rgba(235, 246, 252, 165);
    color: #88A8BC;
    border: 1px solid rgba(175, 212, 232, 120);
}

QPushButton#primaryScanButton {
    background: qlineargradient(x1:0, y1:0, x2:1, y2:1,
                                stop:0 #00ECFF,
                                stop:0.52 #00BBE8,
                                stop:1 #0088C6);
    color: #03192B;
    border: 1.5px solid #72F7FF;
    border-radius: 7px;
    padding: 6px 20px;
    font-weight: 900;
    letter-spacing: 0.9px;
}
QPushButton#primaryScanButton:hover {
    background: qlineargradient(x1:0, y1:0, x2:1, y2:1,
                                stop:0 #3CF4FF,
                                stop:0.52 #00D2FF,
                                stop:1 #009DE0);
    border: 1.6px solid #B5FCFF;
    color: #021424;
}
QPushButton#primaryScanButton:pressed {
    background: qlineargradient(x1:0, y1:0, x2:1, y2:1,
                                stop:0 #00C8E8,
                                stop:1 #0074AE);
}
QPushButton#primaryScanButton:disabled {
    background: rgba(206, 230, 242, 185);
    color: #6E91A8;
    border: 1px solid rgba(165, 205, 226, 150);
}

QPushButton#selectFileButton {
    background: qlineargradient(x1:0, y1:0, x2:0, y2:1,
                                stop:0 rgba(232, 252, 255, 238),
                                stop:1 rgba(204, 246, 255, 224));
    color: #062844;
    border: 1.3px solid #00D6FF;
    border-radius: 7px;
    padding: 6px 14px;
    font-weight: 800;
    letter-spacing: 0.5px;
}
QPushButton#selectFileButton:hover {
    background: qlineargradient(x1:0, y1:0, x2:0, y2:1,
                                stop:0 rgba(215, 250, 255, 250),
                                stop:1 rgba(180, 244, 255, 242));
    border: 1.5px solid #00EEFF;
}

QPushButton#subtleButton {
    background-color: rgba(248, 253, 255, 185);
    color: #345C75;
    border: 1px solid rgba(145, 204, 228, 150);
    border-radius: 7px;
    padding: 6px 12px;
    font-weight: 700;
}
QPushButton#subtleButton:hover {
    background-color: rgba(232, 249, 255, 228);
    color: #07223B;
    border: 1.2px solid #00D8FF;
}

QPushButton#dangerButton {
    background-color: rgba(255, 245, 247, 225);
    color: #B41D32;
    border: 1.2px solid #F05E70;
    border-radius: 7px;
}
QPushButton#dangerButton:hover {
    background-color: rgba(254, 226, 231, 240);
    border: 1.5px solid #E02942;
}
QPushButton#dangerButton:disabled {
    background-color: rgba(244, 249, 252, 165);
    color: #A2B8C7;
    border: 1px solid rgba(202, 220, 232, 130);
}

QPushButton#compactButton {
    padding: 4px 11px;
    font-size: 11px;
    border-radius: 6px;
}

/* ---- Dynamic Progress Strip ---- */
QFrame#progressStrip {
    background: qlineargradient(x1:0, y1:0, x2:1, y2:0,
                                stop:0 rgba(220, 250, 255, 225),
                                stop:1 rgba(240, 253, 255, 215));
    border: 1.3px solid #00DCFF;
    border-radius: 8px;
}
QProgressBar#arcticProgress {
    background-color: rgba(255, 255, 255, 210);
    border: 1px solid #35E4FF;
    border-radius: 4px;
    height: 7px;
    text-align: center;
}
QProgressBar#arcticProgress::chunk {
    background: qlineargradient(x1:0, y1:0, x2:1, y2:0,
                                stop:0 #00A8E0,
                                stop:0.65 #00E4FF,
                                stop:1 #98FBFF);
    border-radius: 3px;
}

/* ---- Notices / Alerts ---- */
QLabel#serviceNoticeBanner {
    background: qlineargradient(x1:0, y1:0, x2:1, y2:0,
                                stop:0 rgba(255, 248, 225, 232),
                                stop:1 rgba(255, 252, 240, 222));
    color: #845203;
    border: 1.2px solid #F0B435;
    border-left: 4px solid #F0B435;
    border-radius: 8px;
    padding: 7px 13px;
    font-weight: 700;
    font-size: 12px;
}

QLabel#inlineNotice {
    background-color: rgba(228, 250, 255, 205);
    color: #0D3552;
    border: 1.2px solid #35DFF9;
    border-radius: 7px;
    padding: 6px 10px;
    font-size: 11.5px;
    font-weight: 600;
}

/* ---- Empty Inspection State ---- */
QFrame#emptyResultState {
    background: qlineargradient(x1:0, y1:0, x2:0, y2:1,
                                stop:0 rgba(245, 253, 255, 195),
                                stop:1 rgba(232, 249, 255, 175));
    border: 1.3px dashed rgba(0, 206, 245, 155);
    border-radius: 9px;
}
QLabel#emptyTitle {
    color: #0A2A46;
    font-size: 13px;
    font-weight: 800;
    background: transparent;
}
QLabel#emptySubtitle {
    color: #366985;
    font-size: 11.5px;
    background: transparent;
}

/* ---- Scan Result Frosted Glass Panel ---- */
QFrame#resultPanel {
    background-color: rgba(255, 255, 255, 195);
    border: 1px solid rgba(0, 212, 248, 105);
    border-left: 4px solid #00E0FF;
    border-radius: 8px;
}
QFrame#resultPanel[tone="clean"] {
    border-left: 4px solid #00CE8B;
}
QFrame#resultPanel[tone="suspicious"] {
    border-left: 4px solid #F2AD26;
}
QFrame#resultPanel[tone="malicious"] {
    border-left: 4px solid #EE344A;
}
QFrame#resultPanel[tone="error"] {
    border-left: 4px solid #547B96;
}

QFrame#verdictBanner {
    background: qlineargradient(x1:0, y1:0, x2:1, y2:0,
                                stop:0 rgba(234, 251, 255, 215),
                                stop:1 rgba(255, 255, 255, 200));
    border: 1px solid rgba(0, 212, 248, 120);
    border-radius: 7px;
}

QLabel#verdictBadge {
    background-color: rgba(232, 247, 255, 230);
    color: #07223B;
    border: 1.3px solid #35DCF9;
    border-radius: 6px;
    padding: 4px 12px;
    font-weight: 900;
    font-size: 12.5px;
    letter-spacing: 0.5px;
}
QLabel#verdictBadge[tone="clean"] {
    background-color: rgba(214, 253, 238, 238);
    color: #046B4C;
    border: 1.4px solid #00D68F;
}
QLabel#verdictBadge[tone="suspicious"] {
    background-color: rgba(255, 244, 218, 238);
    color: #8C5703;
    border: 1.4px solid #F2AD26;
}
QLabel#verdictBadge[tone="malicious"] {
    background-color: rgba(254, 226, 231, 240);
    color: #B41D32;
    border: 1.4px solid #EE344A;
}

QLabel#scorePill {
    background-color: rgba(255, 255, 255, 225);
    color: #07223B;
    border: 1.2px solid rgba(0, 204, 244, 155);
    border-radius: 6px;
    padding: 4px 10px;
    font-weight: 800;
    font-size: 12px;
}

QFrame#metaGridBox {
    background-color: rgba(238, 251, 255, 195);
    border: 1px solid rgba(0, 208, 246, 110);
    border-radius: 7px;
}

QLabel#metaLabel {
    color: #09253F;
    font-size: 11.5px;
    background: transparent;
}
QLabel#metaMono {
    color: #062138;
    font-family: "JetBrains Mono", "Cascadia Code", "Consolas", monospace;
    font-size: 11px;
    background: transparent;
}
QLabel#sectionSubheading {
    color: #07223B;
    font-size: 11.5px;
    font-weight: 800;
    letter-spacing: 0.5px;
    background: transparent;
}
QLabel#mutedText {
    color: #3E6C87;
    font-size: 11.5px;
    background: transparent;
}

/* ---- System Telemetry Glass Rows ---- */
QFrame#telemetryBox {
    background-color: rgba(238, 251, 255, 190);
    border: 1px solid rgba(0, 208, 246, 115);
    border-radius: 7px;
}
QLabel#telemetryItem {
    color: #08233C;
    font-size: 11.5px;
    font-weight: 700;
    background: transparent;
}
QLabel#telemetryMuted {
    color: #3E6C87;
    font-size: 11px;
    font-weight: 600;
    background: transparent;
}

/* ---- Frosted Glass Tables ---- */
QTableWidget {
    background-color: rgba(255, 255, 255, 210);
    alternate-background-color: rgba(234, 250, 255, 175);
    color: #08233C;
    gridline-color: rgba(0, 200, 240, 62);
    border: 1.2px solid rgba(0, 206, 245, 125);
    border-radius: 7px;
    selection-background-color: rgba(0, 224, 255, 62);
    selection-color: #041A2E;
    font-size: 11.5px;
}
QTableWidget::item {
    padding: 3px 6px;
}
QHeaderView::section {
    background: qlineargradient(x1:0, y1:0, x2:0, y2:1,
                                stop:0 rgba(226, 249, 255, 232),
                                stop:1 rgba(212, 245, 255, 218));
    color: #082B47;
    border: none;
    border-bottom: 1.6px solid #00D8FF;
    border-right: 1px solid rgba(0, 198, 240, 75);
    padding: 5px 7px;
    font-weight: 800;
    font-size: 11px;
}

/* ---- About & Limits Compact Footer ---- */
QLabel#aboutBody {
    color: #2A5672;
    font-size: 11px;
    background: transparent;
}

/* ---- Neon Cyan Glass Scrollbars ---- */
QScrollBar:vertical {
    background: rgba(220, 246, 255, 140);
    width: 7px;
    margin: 0px;
    border-radius: 3px;
}
QScrollBar::handle:vertical {
    background: rgba(0, 198, 242, 145);
    border-radius: 3px;
    min-height: 24px;
}
QScrollBar::handle:vertical:hover {
    background: #00E5FF;
}
QScrollBar::add-line:vertical, QScrollBar::sub-line:vertical {
    height: 0px;
}
QScrollBar:horizontal {
    background: rgba(220, 246, 255, 140);
    height: 7px;
    margin: 0px;
    border-radius: 3px;
}
QScrollBar::handle:horizontal {
    background: rgba(0, 198, 242, 145);
    border-radius: 3px;
    min-width: 24px;
}
QScrollBar::handle:horizontal:hover {
    background: #00E5FF;
}
QScrollBar::add-line:horizontal, QScrollBar::sub-line:horizontal {
    width: 0px;
}
)QSS");
}

}  // namespace mie::ui
