#include "arctic_theme.hpp"

#include <algorithm>

#include <QImageReader>
#include <QPainter>
#include <QPainterPath>
#include <QPen>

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
    const qreal pad = s * 0.12;
    const qreal corner = s * 0.22;

    // Electric Cyan corner brackets
    QPen cyan_pen(QColor(QStringLiteral("#00C8F0")), std::max<qreal>(1.6, s * 0.055), Qt::SolidLine,
                  Qt::SquareCap, Qt::MiterJoin);
    p.setPen(cyan_pen);
    p.drawLine(QPointF(pad, pad + corner), QPointF(pad, pad));
    p.drawLine(QPointF(pad, pad), QPointF(pad + corner, pad));
    p.drawLine(QPointF(s - pad - corner, pad), QPointF(s - pad, pad));
    p.drawLine(QPointF(s - pad, pad), QPointF(s - pad, pad + corner));
    p.drawLine(QPointF(pad, s - pad - corner), QPointF(pad, s - pad));
    p.drawLine(QPointF(pad, s - pad), QPointF(pad + corner, s - pad));
    p.drawLine(QPointF(s - pad - corner, s - pad), QPointF(s - pad, s - pad));
    p.drawLine(QPointF(s - pad, s - pad - corner), QPointF(s - pad, s - pad));

    // Geometric document silhouette in Deep Navy
    const qreal dx1 = s * 0.34;
    const qreal dx2 = s * 0.66;
    const qreal dy1 = s * 0.25;
    const qreal dy2 = s * 0.75;
    const qreal fold = s * 0.10;
    QPainterPath doc;
    doc.moveTo(dx1, dy1);
    doc.lineTo(dx2 - fold, dy1);
    doc.lineTo(dx2, dy1 + fold);
    doc.lineTo(dx2, dy2);
    doc.lineTo(dx1, dy2);
    doc.closeSubpath();

    p.setPen(QPen(QColor(QStringLiteral("#0E2A42")), std::max<qreal>(1.4, s * 0.048), Qt::SolidLine,
                  Qt::SquareCap, Qt::MiterJoin));
    p.setBrush(QColor(QStringLiteral("#FFFFFF")));
    p.drawPath(doc);

    // Precision horizontal scan beam
    p.setPen(QPen(QColor(QStringLiteral("#00C8F0")), std::max<qreal>(1.6, s * 0.052)));
    p.drawLine(QPointF(dx1 - s * 0.07, s * 0.53), QPointF(dx2 + s * 0.07, s * 0.53));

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

    // Outer technical ring
    p.setPen(QPen(QColor(QStringLiteral("#B9E3F5")), std::max<qreal>(1.4, s * 0.04)));
    p.setBrush(QColor(QStringLiteral("#F4FAFE")));
    p.drawEllipse(QPointF(c, c), s * 0.38, s * 0.38);

    // Inner precision crosshair ring
    p.setPen(QPen(QColor(QStringLiteral("#00C8F0")), std::max<qreal>(1.4, s * 0.042)));
    p.setBrush(Qt::NoBrush);
    p.drawEllipse(QPointF(c, c), s * 0.20, s * 0.20);

    // Axis ticks
    p.drawLine(QPointF(c, s * 0.08), QPointF(c, s * 0.22));
    p.drawLine(QPointF(c, s * 0.78), QPointF(c, s * 0.92));
    p.drawLine(QPointF(s * 0.08, c), QPointF(s * 0.22, c));
    p.drawLine(QPointF(s * 0.78, c), QPointF(s * 0.92, c));

    // Center focus point
    p.setPen(Qt::NoPen);
    p.setBrush(QColor(QStringLiteral("#0E2A42")));
    p.drawEllipse(QPointF(c, c), s * 0.055, s * 0.055);

    p.end();
    return pixmap;
}

QString arctic_stylesheet() {
    return QStringLiteral(R"QSS(
/* ==========================================================================
   DEXMOND MIE V1.0 — ARCTIC INTELLIGENCE WORKSTATION
   Clean Arctic white surfaces, icy-blue workstation canvas, electric cyan
   accents, deep navy technical typography.
   ========================================================================== */

QMainWindow, QWidget#arcticRoot {
    background-color: #EEF5FA;
    color: #0E2438;
    font-family: "Inter", "Segoe UI", "Noto Sans", "Ubuntu", sans-serif;
    font-size: 12.5px;
}

QScrollArea#workspaceScroll, QWidget#workspaceContent {
    background-color: #EEF5FA;
    border: none;
}

/* ---- Application Header Toolbar ---- */
QFrame#arcticHeader {
    background-color: #FFFFFF;
    border: none;
    border-bottom: 2px solid #00CCF5;
}

QLabel#headerBrand {
    color: #0B2034;
    font-size: 15px;
    font-weight: 800;
    letter-spacing: 1.4px;
}

QLabel#headerSubtitle {
    color: #546E82;
    font-size: 11px;
    font-weight: 500;
    letter-spacing: 0.3px;
}

QLabel#headerVersionPill {
    background-color: #EBF9FF;
    color: #056782;
    border: 1px solid #6CE0FA;
    border-radius: 3px;
    padding: 2px 8px;
    font-size: 11px;
    font-weight: 700;
    letter-spacing: 0.6px;
}

QLabel#headerStatusPill {
    background-color: #F4F8FB;
    color: #16324A;
    border: 1px solid #D1E3EF;
    border-radius: 3px;
    padding: 4px 10px;
    font-size: 11.5px;
    font-weight: 600;
}
QLabel#headerStatusPill[tone="ok"] {
    background-color: #E8F8F2;
    color: #0C7552;
    border: 1px solid #35B78A;
}
QLabel#headerStatusPill[tone="warn"] {
    background-color: #FFF7E5;
    color: #966107;
    border: 1px solid #E5A93B;
}
QLabel#headerStatusPill[tone="danger"] {
    background-color: #FDECEF;
    color: #B42336;
    border: 1px solid #E25B69;
}

QLabel#headerTimestamp {
    color: #627B8E;
    font-size: 11px;
    font-weight: 500;
}

/* ---- Workstation Cards ---- */
QFrame#workstationCard {
    background-color: #FFFFFF;
    border: 1px solid #D3E4F0;
    border-radius: 4px;
}

QFrame#workstationCardHeader {
    background-color: #F7FBFE;
    border: none;
    border-bottom: 1px solid #E2EFF8;
    border-top-left-radius: 3px;
    border-top-right-radius: 3px;
}

QLabel#cardTitle {
    color: #0E2438;
    font-size: 11.5px;
    font-weight: 800;
    letter-spacing: 1.0px;
}

QLabel#cardCountPill {
    background-color: #EBF9FF;
    color: #066C87;
    border: 1px solid #8CE5FA;
    border-radius: 3px;
    padding: 1px 7px;
    font-size: 10.5px;
    font-weight: 700;
}

/* ---- Compact Drop Zone ---- */
QFrame#dropZone {
    background-color: #F6FBFE;
    border: 1.5px dashed #5BD9F7;
    border-radius: 4px;
}
QFrame#dropZone:hover, QFrame#dropZone[dragActive="true"] {
    background-color: #E8F9FF;
    border: 1.5px solid #00C8F0;
}
QLabel#dropPrimary {
    color: #0E2438;
    font-size: 13px;
    font-weight: 700;
}
QLabel#dropSecondary {
    color: #5A7387;
    font-size: 11.5px;
}

/* ---- Selected File Pre-Scan Strip ---- */
QFrame#selectedFileStrip {
    background-color: #F4FAFE;
    border: 1px solid #D4EAF7;
    border-left: 3px solid #00CCF5;
    border-radius: 3px;
}
QLabel#selectedFileName {
    color: #0E2438;
    font-size: 12px;
    font-weight: 700;
}
QLabel#selectedFileMeta {
    color: #536D82;
    font-size: 11.5px;
}

/* ---- Inputs ---- */
QLineEdit {
    background-color: #FFFFFF;
    color: #0E2438;
    border: 1px solid #C2DAE9;
    border-radius: 3px;
    padding: 6px 10px;
    font-size: 12px;
    selection-background-color: #00CCF5;
    selection-color: #0B2034;
}
QLineEdit:hover {
    border: 1px solid #59D8F7;
}
QLineEdit:focus {
    border: 1.5px solid #00C8F0;
    background-color: #FAFEFF;
}

/* ---- Buttons ---- */
QPushButton {
    background-color: #FFFFFF;
    color: #0E2438;
    border: 1px solid #C2DAE9;
    border-radius: 3px;
    padding: 6px 12px;
    font-weight: 600;
    font-size: 11.5px;
}
QPushButton:hover {
    background-color: #F2F9FD;
    border: 1px solid #4AD4F5;
}
QPushButton:pressed {
    background-color: #E3F6FC;
    border: 1px solid #00BFE8;
}
QPushButton:focus {
    border: 1.5px solid #00C8F0;
}
QPushButton:disabled {
    background-color: #F6F9FB;
    color: #9BB0BF;
    border: 1px solid #E1ECF4;
}

QPushButton#primaryScanButton {
    background-color: #0B2840;
    color: #FFFFFF;
    border: 1.5px solid #00CCF5;
    padding: 6px 18px;
    font-weight: 700;
    letter-spacing: 0.8px;
}
QPushButton#primaryScanButton:hover {
    background-color: #103758;
    border: 1.5px solid #35DEFF;
}
QPushButton#primaryScanButton:pressed {
    background-color: #081E30;
}
QPushButton#primaryScanButton:disabled {
    background-color: #D7E5EE;
    color: #7D95A8;
    border: 1px solid #C4D8E6;
}

QPushButton#selectFileButton {
    background-color: #EBF9FF;
    color: #0B2438;
    border: 1px solid #59D8F7;
    padding: 6px 13px;
    font-weight: 700;
    letter-spacing: 0.4px;
}
QPushButton#selectFileButton:hover {
    background-color: #D9F4FF;
    border: 1px solid #00C8F0;
}

QPushButton#subtleButton {
    background-color: #F7FAFC;
    color: #466075;
    border: 1px solid #D0E1EC;
    padding: 6px 11px;
    font-weight: 600;
}
QPushButton#subtleButton:hover {
    background-color: #EDF5FA;
    color: #0E2438;
    border: 1px solid #7BDDF7;
}

QPushButton#dangerButton {
    background-color: #FFFFFF;
    color: #B42336;
    border: 1px solid #E2717D;
}
QPushButton#dangerButton:hover {
    background-color: #FDECEF;
    border: 1.5px solid #D6394B;
}
QPushButton#dangerButton:disabled {
    background-color: #F7F9FB;
    color: #B5C4CF;
    border: 1px solid #E3ECF2;
}

QPushButton#compactButton {
    padding: 4px 9px;
    font-size: 11px;
}

/* ---- Progress Strip ---- */
QFrame#progressStrip {
    background-color: #F1FAFF;
    border: 1px solid #5BD9F7;
    border-radius: 4px;
}
QProgressBar#arcticProgress {
    background-color: #DDF5FE;
    border: 1px solid #7CE1FA;
    border-radius: 2px;
    height: 6px;
    text-align: center;
}
QProgressBar#arcticProgress::chunk {
    background-color: #00C8F0;
    border-radius: 2px;
}

/* ---- Notices / Alerts ---- */
QLabel#serviceNoticeBanner {
    background-color: #FFF7E5;
    color: #875705;
    border: 1px solid #E5A93B;
    border-left: 4px solid #E5A93B;
    border-radius: 3px;
    padding: 7px 12px;
    font-weight: 600;
    font-size: 12px;
}

QLabel#inlineNotice {
    background-color: #F4FAFE;
    color: #16324A;
    border: 1px solid #96E3F8;
    border-radius: 3px;
    padding: 6px 10px;
    font-size: 11.5px;
}

/* ---- Empty Inspection State ---- */
QFrame#emptyResultState {
    background-color: #FAFDFF;
    border: 1px dashed #CEE2EE;
    border-radius: 4px;
}
QLabel#emptyTitle {
    color: #1A364F;
    font-size: 13px;
    font-weight: 700;
}
QLabel#emptySubtitle {
    color: #647E93;
    font-size: 11.5px;
}

/* ---- Scan Result Panel ---- */
QFrame#resultPanel {
    background-color: #FFFFFF;
    border: none;
    border-left: 4px solid #00CCF5;
    border-radius: 2px;
}
QFrame#resultPanel[tone="clean"] {
    border-left: 4px solid #16A879;
}
QFrame#resultPanel[tone="suspicious"] {
    border-left: 4px solid #E5A527;
}
QFrame#resultPanel[tone="malicious"] {
    border-left: 4px solid #DF3E4E;
}
QFrame#resultPanel[tone="error"] {
    border-left: 4px solid #647B8E;
}

QFrame#verdictBanner {
    background-color: #F6FBFE;
    border: 1px solid #DFEEF7;
    border-radius: 3px;
}

QLabel#verdictBadge {
    background-color: #EEF5FA;
    color: #0E2438;
    border: 1px solid #C2DAE9;
    border-radius: 3px;
    padding: 4px 11px;
    font-weight: 800;
    font-size: 12.5px;
    letter-spacing: 0.4px;
}
QLabel#verdictBadge[tone="clean"] {
    background-color: #E8F8F2;
    color: #0C7552;
    border: 1px solid #2FB688;
}
QLabel#verdictBadge[tone="suspicious"] {
    background-color: #FFF7E5;
    color: #966107;
    border: 1px solid #E5A527;
}
QLabel#verdictBadge[tone="malicious"] {
    background-color: #FDECEF;
    color: #B42336;
    border: 1px solid #DF3E4E;
}

QLabel#scorePill {
    background-color: #FFFFFF;
    color: #0E2438;
    border: 1px solid #C8DFEE;
    border-radius: 3px;
    padding: 4px 9px;
    font-weight: 700;
    font-size: 12px;
}

QFrame#metaGridBox {
    background-color: #F7FBFE;
    border: 1px solid #E1EFF8;
    border-radius: 3px;
}

QLabel#metaLabel {
    color: #0E2438;
    font-size: 11.5px;
}
QLabel#metaMono {
    color: #0E2438;
    font-family: "JetBrains Mono", "Cascadia Code", "Consolas", monospace;
    font-size: 11px;
}
QLabel#sectionSubheading {
    color: #0E2438;
    font-size: 11.5px;
    font-weight: 700;
    letter-spacing: 0.4px;
}
QLabel#mutedText {
    color: #5E778B;
    font-size: 11.5px;
}

/* ---- System Telemetry Rows ---- */
QFrame#telemetryBox {
    background-color: #F7FBFE;
    border: 1px solid #E2EFF8;
    border-radius: 3px;
}
QLabel#telemetryItem {
    color: #0E2438;
    font-size: 11.5px;
    font-weight: 600;
}
QLabel#telemetryMuted {
    color: #5E778B;
    font-size: 11px;
    font-weight: 500;
}

/* ---- Tables ---- */
QTableWidget {
    background-color: #FFFFFF;
    alternate-background-color: #F8FCFF;
    color: #0E2438;
    gridline-color: #E7F0F7;
    border: 1px solid #D6E7F2;
    border-radius: 3px;
    selection-background-color: #E5F8FF;
    selection-color: #0B2034;
    font-size: 11.5px;
}
QTableWidget::item {
    padding: 3px 6px;
}
QHeaderView::section {
    background-color: #F3F9FD;
    color: #16334B;
    border: none;
    border-bottom: 1.5px solid #4CD4F6;
    border-right: 1px solid #E5EFF7;
    padding: 5px 7px;
    font-weight: 700;
    font-size: 11px;
}

/* ---- About & Limits Compact Footer ---- */
QLabel#aboutBody {
    color: #3A556B;
    font-size: 11px;
}

/* ---- Scrollbars ---- */
QScrollBar:vertical {
    background: #EFF6FB;
    width: 7px;
    margin: 0px;
}
QScrollBar::handle:vertical {
    background: #B8D8EA;
    border-radius: 3px;
    min-height: 24px;
}
QScrollBar::handle:vertical:hover {
    background: #35D4F7;
}
QScrollBar::add-line:vertical, QScrollBar::sub-line:vertical {
    height: 0px;
}
QScrollBar:horizontal {
    background: #EFF6FB;
    height: 7px;
    margin: 0px;
}
QScrollBar::handle:horizontal {
    background: #B8D8EA;
    border-radius: 3px;
    min-width: 24px;
}
QScrollBar::handle:horizontal:hover {
    background: #35D4F7;
}
QScrollBar::add-line:horizontal, QScrollBar::sub-line:horizontal {
    width: 0px;
}
)QSS");
}

}  // namespace mie::ui
