#include "arctic_theme.hpp"

#include <QPainter>
#include <QPainterPath>
#include <QPen>
#include <QPolygonF>

namespace mie::ui {

QPixmap make_dexmond_logo_pixmap(int size) {
    const int px = size < 16 ? 16 : size;
    QPixmap pixmap(px, px);
    pixmap.fill(Qt::transparent);

    QPainter p(&pixmap);
    p.setRenderHint(QPainter::Antialiasing, true);

    const qreal s = static_cast<qreal>(px);
    const qreal m = s * 0.08;

    // Outer hexagonal precision frame (Deep Navy #102638 with crisp Neon Cyan #00D9FF edge)
    QPolygonF outer;
    outer << QPointF(s * 0.50, m)
          << QPointF(s - m, s * 0.28)
          << QPointF(s - m, s * 0.72)
          << QPointF(s * 0.50, s - m)
          << QPointF(m, s * 0.72)
          << QPointF(m, s * 0.28);

    p.setPen(QPen(QColor(QStringLiteral("#00D9FF")), std::max<qreal>(1.4, s * 0.055), Qt::SolidLine,
                  Qt::SquareCap, Qt::MiterJoin));
    p.setBrush(QColor(QStringLiteral("#102638")));
    p.drawPolygon(outer);

    // Inner geometric "D" / inspection facet in pure white and neon cyan
    QPainterPath inner;
    inner.moveTo(s * 0.34, s * 0.30);
    inner.lineTo(s * 0.53, s * 0.30);
    inner.lineTo(s * 0.68, s * 0.42);
    inner.lineTo(s * 0.68, s * 0.58);
    inner.lineTo(s * 0.53, s * 0.70);
    inner.lineTo(s * 0.34, s * 0.70);
    inner.closeSubpath();

    p.setPen(QPen(QColor(QStringLiteral("#FFFFFF")), std::max<qreal>(1.4, s * 0.065), Qt::SolidLine,
                  Qt::SquareCap, Qt::MiterJoin));
    p.setBrush(Qt::NoBrush);
    p.drawPath(inner);

    // Neon cyan precision inspection core dot
    p.setPen(Qt::NoPen);
    p.setBrush(QColor(QStringLiteral("#00D9FF")));
    const qreal r = std::max<qreal>(1.8, s * 0.075);
    p.drawEllipse(QPointF(s * 0.50, s * 0.50), r, r);

    p.end();
    return pixmap;
}

QIcon make_program_icon() {
    QIcon icon;
    icon.addPixmap(make_dexmond_logo_pixmap(16));
    icon.addPixmap(make_dexmond_logo_pixmap(32));
    icon.addPixmap(make_dexmond_logo_pixmap(48));
    icon.addPixmap(make_dexmond_logo_pixmap(64));
    return icon;
}

QPixmap make_drop_reticle_pixmap(int size) {
    const int px = size < 24 ? 24 : size;
    QPixmap pixmap(px, px);
    pixmap.fill(Qt::transparent);

    QPainter p(&pixmap);
    p.setRenderHint(QPainter::Antialiasing, true);

    const qreal s = static_cast<qreal>(px);
    const qreal pad = s * 0.14;
    const qreal corner = s * 0.20;

    // Corner precision brackets in Neon Cyan (#00D9FF)
    QPen cyan_pen(QColor(QStringLiteral("#00D9FF")), std::max<qreal>(1.6, s * 0.055), Qt::SolidLine,
                  Qt::SquareCap, Qt::MiterJoin);
    p.setPen(cyan_pen);
    // Top-left
    p.drawLine(QPointF(pad, pad + corner), QPointF(pad, pad));
    p.drawLine(QPointF(pad, pad), QPointF(pad + corner, pad));
    // Top-right
    p.drawLine(QPointF(s - pad - corner, pad), QPointF(s - pad, pad));
    p.drawLine(QPointF(s - pad, pad), QPointF(s - pad, pad + corner));
    // Bottom-left
    p.drawLine(QPointF(pad, s - pad - corner), QPointF(pad, s - pad));
    p.drawLine(QPointF(pad, s - pad), QPointF(pad + corner, s - pad));
    // Bottom-right
    p.drawLine(QPointF(s - pad - corner, s - pad), QPointF(s - pad, s - pad));
    p.drawLine(QPointF(s - pad, s - pad - corner), QPointF(s - pad, s - pad));

    // Geometric document outline in Deep Navy (#102638)
    const qreal dx1 = s * 0.34;
    const qreal dx2 = s * 0.66;
    const qreal dy1 = s * 0.27;
    const qreal dy2 = s * 0.73;
    const qreal fold = s * 0.10;
    QPainterPath doc;
    doc.moveTo(dx1, dy1);
    doc.lineTo(dx2 - fold, dy1);
    doc.lineTo(dx2, dy1 + fold);
    doc.lineTo(dx2, dy2);
    doc.lineTo(dx1, dy2);
    doc.closeSubpath();

    QPen navy_pen(QColor(QStringLiteral("#102638")), std::max<qreal>(1.5, s * 0.048), Qt::SolidLine,
                  Qt::SquareCap, Qt::MiterJoin);
    p.setPen(navy_pen);
    p.setBrush(QColor(QStringLiteral("#FFFFFF")));
    p.drawPath(doc);

    // Subtle scan line across document in Neon Cyan
    p.setPen(QPen(QColor(QStringLiteral("#00D9FF")), std::max<qreal>(1.5, s * 0.048)));
    p.drawLine(QPointF(dx1 - s * 0.06, s * 0.52), QPointF(dx2 + s * 0.06, s * 0.52));

    p.end();
    return pixmap;
}

QString arctic_stylesheet() {
    return QStringLiteral(R"QSS(
/* ---- Dexmond MIE — White Arctic / Neon Cyan ---- */
QMainWindow, QWidget#arcticRoot {
    background-color: #FFFFFF;
    color: #102638;
    font-family: "Inter", "Segoe UI", "Noto Sans", "Ubuntu", sans-serif;
    font-size: 13px;
}

QScrollArea#workspaceScroll, QWidget#workspaceContent {
    background-color: #FFFFFF;
    border: none;
}

/* ---- Top Header ---- */
QFrame#arcticHeader {
    background-color: #FFFFFF;
    border: none;
    border-bottom: 2px solid #00D9FF;
}

QLabel#headerBrand {
    color: #102638;
    font-size: 15px;
    font-weight: 700;
    letter-spacing: 1.2px;
}

QLabel#headerVersionPill {
    background-color: #F3F8FC;
    color: #64798A;
    border: 1px solid #55DFFF;
    border-radius: 3px;
    padding: 2px 7px;
    font-size: 11px;
    font-weight: 600;
}

QLabel#headerStatusPill {
    background-color: #F3F8FC;
    color: #102638;
    border: 1px solid #DCEAF4;
    border-radius: 3px;
    padding: 3px 9px;
    font-size: 11.5px;
    font-weight: 600;
}
QLabel#headerStatusPill[tone="ok"] {
    background-color: #EAF8F3;
    color: #0E7A56;
    border: 1px solid #16A879;
}
QLabel#headerStatusPill[tone="warn"] {
    background-color: #FEF8EA;
    color: #9C6A0B;
    border: 1px solid #E7A52A;
}
QLabel#headerStatusPill[tone="danger"] {
    background-color: #FDEEEF;
    color: #B42B37;
    border: 1px solid #E34D59;
}

/* ---- Hero Title & Subtitle ---- */
QLabel#heroTitle {
    color: #102638;
    font-size: 19px;
    font-weight: 700;
    letter-spacing: 1.8px;
}

QLabel#heroSubtitle {
    color: #64798A;
    font-size: 12.5px;
}

/* ---- Drop Zone ---- */
QFrame#dropZone {
    background-color: #F3F8FC;
    border: 1.5px dashed #55DFFF;
    border-radius: 4px;
}
QFrame#dropZone:hover, QFrame#dropZone[dragActive="true"] {
    background-color: #E8FAFF;
    border: 1.5px solid #00D9FF;
}
QLabel#dropPrimary {
    color: #102638;
    font-size: 14px;
    font-weight: 600;
}
QLabel#dropSecondary {
    color: #64798A;
    font-size: 12px;
}

/* ---- Inputs ---- */
QLineEdit {
    background-color: #FFFFFF;
    color: #102638;
    border: 1px solid #C6DCEB;
    border-radius: 3px;
    padding: 7px 10px;
    selection-background-color: #00D9FF;
    selection-color: #102638;
}
QLineEdit:hover {
    border: 1px solid #55DFFF;
}
QLineEdit:focus {
    border: 1.5px solid #00D9FF;
    background-color: #FAFEFF;
}

/* ---- Buttons ---- */
QPushButton {
    background-color: #FFFFFF;
    color: #102638;
    border: 1px solid #C6DCEB;
    border-radius: 3px;
    padding: 7px 14px;
    font-weight: 600;
    font-size: 12px;
}
QPushButton:hover {
    background-color: #F3F8FC;
    border: 1px solid #55DFFF;
}
QPushButton:pressed {
    background-color: #E8FAFF;
    border: 1px solid #00D9FF;
}
QPushButton:focus {
    border: 1.5px solid #00D9FF;
}
QPushButton:disabled {
    background-color: #F6F9FB;
    color: #9BB0BF;
    border: 1px solid #E1ECF4;
}

QPushButton#primaryScanButton {
    background-color: #E8FAFF;
    color: #0B2236;
    border: 1.5px solid #00D9FF;
    padding: 7px 20px;
    font-weight: 700;
    letter-spacing: 0.8px;
}
QPushButton#primaryScanButton:hover {
    background-color: #D2F5FF;
    border: 1.5px solid #00C2E6;
}
QPushButton#primaryScanButton:pressed {
    background-color: #B8EEFF;
}

QPushButton#selectFileButton {
    background-color: #FFFFFF;
    color: #102638;
    border: 1px solid #55DFFF;
    padding: 7px 16px;
    font-weight: 600;
    letter-spacing: 0.6px;
}
QPushButton#selectFileButton:hover {
    background-color: #E8FAFF;
    border: 1px solid #00D9FF;
}

QPushButton#dangerButton {
    background-color: #FFFFFF;
    color: #C43340;
    border: 1px solid #E34D59;
}
QPushButton#dangerButton:hover {
    background-color: #FDEEEF;
    border: 1.5px solid #E34D59;
}

QPushButton#compactButton {
    padding: 4px 10px;
    font-size: 11.5px;
}

/* ---- Progress Bar ---- */
QFrame#progressStrip {
    background-color: #F3F8FC;
    border: 1px solid #55DFFF;
    border-radius: 3px;
}
QProgressBar#arcticProgress {
    background-color: #E8FAFF;
    border: 1px solid #55DFFF;
    border-radius: 2px;
    height: 6px;
    text-align: center;
}
QProgressBar#arcticProgress::chunk {
    background-color: #00D9FF;
    border-radius: 2px;
}

/* ---- Notices / Banners ---- */
QLabel#serviceNoticeBanner {
    background-color: #FEF8EA;
    color: #8A5A06;
    border: 1px solid #E7A52A;
    border-left: 3px solid #E7A52A;
    border-radius: 3px;
    padding: 8px 12px;
    font-weight: 500;
}

QLabel#inlineNotice {
    background-color: #F3F8FC;
    color: #102638;
    border: 1px solid #55DFFF;
    border-radius: 3px;
    padding: 7px 10px;
}

/* ---- Scan Result Panel ---- */
QFrame#resultPanel {
    background-color: #FFFFFF;
    border: 1px solid #DCEAF4;
    border-left: 3px solid #00D9FF;
    border-radius: 3px;
}
QFrame#resultPanel[tone="clean"] {
    border-left: 3px solid #16A879;
}
QFrame#resultPanel[tone="suspicious"] {
    border-left: 3px solid #E7A52A;
}
QFrame#resultPanel[tone="malicious"] {
    border-left: 3px solid #E34D59;
}
QFrame#resultPanel[tone="error"] {
    border-left: 3px solid #64798A;
}

QLabel#verdictBadge {
    background-color: #F3F8FC;
    color: #102638;
    border: 1px solid #C6DCEB;
    border-radius: 3px;
    padding: 4px 10px;
    font-weight: 700;
    font-size: 12.5px;
}
QLabel#verdictBadge[tone="clean"] {
    background-color: #EAF8F3;
    color: #0E7A56;
    border: 1px solid #16A879;
}
QLabel#verdictBadge[tone="suspicious"] {
    background-color: #FEF8EA;
    color: #9C6A0B;
    border: 1px solid #E7A52A;
}
QLabel#verdictBadge[tone="malicious"] {
    background-color: #FDEEEF;
    color: #B42B37;
    border: 1px solid #E34D59;
}

QFrame#metaGridBox {
    background-color: #F3F8FC;
    border: 1px solid #E2EFF7;
    border-radius: 3px;
}

QLabel#metaLabel {
    color: #102638;
    font-size: 12px;
}
QLabel#metaMono {
    color: #102638;
    font-family: "JetBrains Mono", "Cascadia Code", "Consolas", monospace;
    font-size: 11.5px;
}
QLabel#sectionSubheading {
    color: #102638;
    font-size: 12px;
    font-weight: 700;
}
QLabel#mutedText {
    color: #64798A;
    font-size: 12px;
}

/* ---- Expandable Inline Sections ---- */
QFrame#collapsibleFrame {
    background-color: #FFFFFF;
    border: 1px solid #DCEAF4;
    border-radius: 3px;
}
QPushButton#collapsibleHeader {
    background-color: #F3F8FC;
    color: #102638;
    border: none;
    border-radius: 2px;
    padding: 9px 12px;
    text-align: left;
    font-size: 12.5px;
    font-weight: 700;
    letter-spacing: 0.4px;
}
QPushButton#collapsibleHeader:hover {
    background-color: #E8FAFF;
    color: #0B2236;
}
QPushButton#collapsibleHeader:focus {
    border: 1.5px solid #00D9FF;
}

/* ---- Tables ---- */
QTableWidget {
    background-color: #FFFFFF;
    alternate-background-color: #F8FBFE;
    color: #102638;
    gridline-color: #E5EFF7;
    border: 1px solid #DCEAF4;
    border-radius: 2px;
    selection-background-color: #E8FAFF;
    selection-color: #102638;
    font-size: 12px;
}
QHeaderView::section {
    background-color: #F3F8FC;
    color: #102638;
    border: none;
    border-bottom: 1.5px solid #55DFFF;
    border-right: 1px solid #E5EFF7;
    padding: 5px 8px;
    font-weight: 700;
    font-size: 11.5px;
}

/* ---- Bottom Engine Status Bar ---- */
QFrame#arcticStatusBar {
    background-color: #F3F8FC;
    border-top: 1px solid #DCEAF4;
}
QLabel#statusItem {
    color: #102638;
    font-size: 11.5px;
    font-weight: 500;
}
QLabel#statusDivider {
    color: #9BB7CA;
    font-size: 11.5px;
}

/* ---- Scrollbars ---- */
QScrollBar:vertical {
    background: #F3F8FC;
    width: 8px;
    margin: 0px;
}
QScrollBar::handle:vertical {
    background: #B8D8EA;
    border-radius: 3px;
    min-height: 24px;
}
QScrollBar::handle:vertical:hover {
    background: #55DFFF;
}
QScrollBar::add-line:vertical, QScrollBar::sub-line:vertical {
    height: 0px;
}
)QSS");
}

}  // namespace mie::ui
