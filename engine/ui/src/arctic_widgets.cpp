#include "arctic_widgets.hpp"

#include <algorithm>
#include <cmath>

#include <QDir>
#include <QGraphicsDropShadowEffect>
#include <QGuiApplication>
#include <QLinearGradient>
#include <QMimeData>
#include <QPainter>
#include <QPainterPath>
#include <QPen>
#include <QRadialGradient>
#include <QStyle>
#include <QUrl>

#include "arctic_theme.hpp"

namespace mie::ui {

namespace {

bool is_offscreen_platform() {
    return QGuiApplication::platformName() == QStringLiteral("offscreen");
}

}  // namespace

// ---- ArcticGlassCanvas ------------------------------------------------------------

ArcticGlassCanvas::ArcticGlassCanvas(QWidget* parent) : QWidget(parent) {
    setObjectName(QStringLiteral("workspaceContent"));
    setAttribute(Qt::WA_StyledBackground, false);
}

void ArcticGlassCanvas::paintEvent(QPaintEvent*) {
    QPainter p(this);
    p.setRenderHint(QPainter::Antialiasing, true);

    const QRectF r(rect());

    // Luminous icy arctic gradient canvas
    QLinearGradient base(r.topLeft(), r.bottomRight());
    base.setColorAt(0.0, QColor(QStringLiteral("#F0FBFF")));
    base.setColorAt(0.38, QColor(QStringLiteral("#DCF4FF")));
    base.setColorAt(0.75, QColor(QStringLiteral("#CBEFFF")));
    base.setColorAt(1.0, QColor(QStringLiteral("#E2F8FF")));
    p.fillRect(r, base);

    // Three ambient electric-cyan light blooms so translucent glass panels visibly glow
    auto paint_bloom = [&](QPointF center, qreal radius, QColor inner) {
        QRadialGradient g(center, radius);
        g.setColorAt(0.0, inner);
        g.setColorAt(0.55, QColor(inner.red(), inner.green(), inner.blue(), inner.alpha() / 3));
        g.setColorAt(1.0, QColor(inner.red(), inner.green(), inner.blue(), 0));
        p.fillRect(r, g);
    };
    paint_bloom(QPointF(r.width() * 0.16, r.height() * 0.18), r.width() * 0.42,
                QColor(0, 236, 255, 62));
    paint_bloom(QPointF(r.width() * 0.86, r.height() * 0.24), r.width() * 0.36,
                QColor(0, 196, 255, 50));
    paint_bloom(QPointF(r.width() * 0.52, r.height() * 0.88), r.width() * 0.44,
                QColor(0, 240, 255, 44));

    // Precision architectural cyan micro-grid (low opacity for razor-sharp foreground readability)
    p.setPen(QPen(QColor(0, 188, 232, 18), 1.0));
    constexpr int kStep = 32;
    for (int x = kStep; x < width(); x += kStep) {
        p.drawLine(x, 0, x, height());
    }
    for (int y = kStep; y < height(); y += kStep) {
        p.drawLine(0, y, width(), y);
    }
}

// ---- NeonGlassHeader --------------------------------------------------------------

NeonGlassHeader::NeonGlassHeader(QWidget* parent) : QFrame(parent), shimmer_timer_(this) {
    setObjectName(QStringLiteral("arcticHeader"));
    setFixedHeight(60);

    if (!is_offscreen_platform()) {
        shimmer_timer_.setInterval(33);  // smooth ~30fps neon edge glide
        connect(&shimmer_timer_, &QTimer::timeout, this, [this]() {
            beam_pos_ += 0.011;
            if (beam_pos_ > 1.35) {
                beam_pos_ = -0.35;
            }
            update();
        });
        shimmer_timer_.start();
    } else {
        beam_pos_ = 0.38;
    }
}

void NeonGlassHeader::paintEvent(QPaintEvent*) {
    QPainter p(this);
    p.setRenderHint(QPainter::Antialiasing, true);

    const QRectF r(rect());

    // Frosted translucent white-ice glass bar
    QLinearGradient glass(r.topLeft(), r.bottomLeft());
    glass.setColorAt(0.0, QColor(255, 255, 255, 242));
    glass.setColorAt(0.55, QColor(242, 252, 255, 228));
    glass.setColorAt(1.0, QColor(226, 248, 255, 234));
    p.fillRect(r, glass);

    // Subtle top specular white glass rim
    p.setPen(QPen(QColor(255, 255, 255, 240), 1.0));
    p.drawLine(QPointF(0.0, 0.5), QPointF(r.width(), 0.5));

    // Base electric cyan bottom bar
    const qreal y_line = r.bottom() - 1.5;
    p.setPen(QPen(QColor(0, 216, 252, 215), 2.4));
    p.drawLine(QPointF(0.0, y_line), QPointF(r.width(), y_line));

    // Traveling luminous neon cyan energy flare along bottom border
    const qreal cx = beam_pos_ * r.width();
    const qreal half_span = std::max<qreal>(120.0, r.width() * 0.16);
    QLinearGradient flare(QPointF(cx - half_span, y_line), QPointF(cx + half_span, y_line));
    flare.setColorAt(0.0, QColor(0, 240, 255, 0));
    flare.setColorAt(0.35, QColor(0, 242, 255, 190));
    flare.setColorAt(0.50, QColor(210, 254, 255, 255));
    flare.setColorAt(0.65, QColor(0, 242, 255, 190));
    flare.setColorAt(1.0, QColor(0, 240, 255, 0));
    p.setPen(QPen(QBrush(flare), 3.0));
    p.drawLine(QPointF(std::max<qreal>(0.0, cx - half_span), y_line),
               QPointF(std::min<qreal>(r.width(), cx + half_span), y_line));
}

// ---- DropZoneWidget ---------------------------------------------------------------

DropZoneWidget::DropZoneWidget(const QString& primary_text,
                               const QString& secondary_text,
                               QWidget* parent)
    : QFrame(parent), anim_timer_(this) {
    setObjectName(QStringLiteral("dropZone"));
    setAcceptDrops(true);
    setCursor(Qt::PointingHandCursor);
    setMinimumHeight(56);
    setMaximumHeight(66);

    auto* row = new QHBoxLayout(this);
    row->setContentsMargins(15, 7, 15, 7);
    row->setSpacing(12);

    icon_label_ = new QLabel(this);
    icon_label_->setPixmap(make_drop_reticle_pixmap(34));
    icon_label_->setFixedSize(34, 34);
    icon_label_->setAlignment(Qt::AlignCenter);
    icon_label_->setAttribute(Qt::WA_TranslucentBackground, true);
    row->addWidget(icon_label_, 0, Qt::AlignVCenter);

    auto* text_col = new QVBoxLayout();
    text_col->setContentsMargins(0, 0, 0, 0);
    text_col->setSpacing(2);

    primary_label_ = new QLabel(primary_text, this);
    primary_label_->setObjectName(QStringLiteral("dropPrimary"));
    primary_label_->setTextFormat(Qt::PlainText);

    secondary_label_ = new QLabel(secondary_text, this);
    secondary_label_->setObjectName(QStringLiteral("dropSecondary"));
    secondary_label_->setTextFormat(Qt::PlainText);

    text_col->addWidget(primary_label_);
    text_col->addWidget(secondary_label_);
    row->addLayout(text_col, 1);

    anim_timer_.setInterval(28);
    connect(&anim_timer_, &QTimer::timeout, this, [this]() {
        dash_offset_ = std::fmod(dash_offset_ + 0.85, 20.0);
        if (scanning_) {
            sweep_pos_ += 0.028;
            if (sweep_pos_ > 1.25) {
                sweep_pos_ = -0.25;
            }
        }
        update();
    });
}

void DropZoneWidget::setScanning(bool scanning) {
    if (scanning_ == scanning) {
        return;
    }
    scanning_ = scanning;
    sweep_pos_ = -0.2;
    updateAnimationTimer();
    update();
}

void DropZoneWidget::dragEnterEvent(QDragEnterEvent* event) {
    if (event->mimeData() != nullptr && event->mimeData()->hasUrls()) {
        for (const QUrl& url : event->mimeData()->urls()) {
            if (url.isLocalFile() && !url.toLocalFile().isEmpty()) {
                setDragActive(true);
                event->acceptProposedAction();
                return;
            }
        }
    }
    event->ignore();
}

void DropZoneWidget::dragLeaveEvent(QDragLeaveEvent* event) {
    setDragActive(false);
    QFrame::dragLeaveEvent(event);
}

void DropZoneWidget::dropEvent(QDropEvent* event) {
    setDragActive(false);
    if (event->mimeData() != nullptr && event->mimeData()->hasUrls()) {
        for (const QUrl& url : event->mimeData()->urls()) {
            if (url.isLocalFile()) {
                // Path text ONLY: never open, stat, or inspect the file on the GUI thread (T-5).
                const QString local = url.toLocalFile();
                if (!local.isEmpty()) {
                    event->acceptProposedAction();
                    emit filePathDropped(QDir::toNativeSeparators(local));
                    return;
                }
            }
        }
    }
    event->ignore();
}

void DropZoneWidget::mouseReleaseEvent(QMouseEvent* event) {
    if (event->button() == Qt::LeftButton && rect().contains(event->pos())) {
        emit activated();
        event->accept();
        return;
    }
    QFrame::mouseReleaseEvent(event);
}

void DropZoneWidget::enterEvent(QEnterEvent* event) {
    hovered_ = true;
    updateAnimationTimer();
    update();
    QFrame::enterEvent(event);
}

void DropZoneWidget::leaveEvent(QEvent* event) {
    hovered_ = false;
    updateAnimationTimer();
    update();
    QFrame::leaveEvent(event);
}

void DropZoneWidget::setDragActive(bool active) {
    drag_active_ = active;
    setProperty("dragActive", active);
    style()->unpolish(this);
    style()->polish(this);
    updateAnimationTimer();
    update();
}

void DropZoneWidget::updateAnimationTimer() {
    if (is_offscreen_platform()) {
        return;
    }
    const bool need_anim = hovered_ || drag_active_ || scanning_;
    if (need_anim && !anim_timer_.isActive()) {
        anim_timer_.start();
    } else if (!need_anim && anim_timer_.isActive()) {
        anim_timer_.stop();
    }
}

void DropZoneWidget::paintEvent(QPaintEvent*) {
    QPainter p(this);
    p.setRenderHint(QPainter::Antialiasing, true);

    const QRectF r = QRectF(rect()).adjusted(1.5, 1.5, -1.5, -1.5);
    constexpr qreal kRadius = 9.0;

    QPainterPath clip;
    clip.addRoundedRect(r, kRadius, kRadius);
    p.save();
    p.setClipPath(clip);

    // Translucent icy-cyan frosted glass fill
    QLinearGradient fill(r.topLeft(), r.bottomRight());
    if (drag_active_ || scanning_) {
        fill.setColorAt(0.0, QColor(202, 248, 255, 228));
        fill.setColorAt(1.0, QColor(232, 253, 255, 218));
    } else if (hovered_) {
        fill.setColorAt(0.0, QColor(218, 250, 255, 218));
        fill.setColorAt(1.0, QColor(244, 253, 255, 210));
    } else {
        fill.setColorAt(0.0, QColor(234, 251, 255, 190));
        fill.setColorAt(1.0, QColor(250, 254, 255, 185));
    }
    p.fillRect(r, fill);

    // Subtle top specular glass reflection
    QLinearGradient sheen(r.topLeft(), QPointF(r.left(), r.top() + r.height() * 0.45));
    sheen.setColorAt(0.0, QColor(255, 255, 255, 165));
    sheen.setColorAt(1.0, QColor(255, 255, 255, 0));
    p.fillRect(QRectF(r.left(), r.top(), r.width(), r.height() * 0.45), sheen);

    // Live sweeping electric-cyan scanner beam during active scan
    if (scanning_) {
        const qreal bx = r.left() + sweep_pos_ * r.width();
        QLinearGradient beam(QPointF(bx - 64.0, r.top()), QPointF(bx + 64.0, r.top()));
        beam.setColorAt(0.0, QColor(0, 238, 255, 0));
        beam.setColorAt(0.42, QColor(0, 238, 255, 58));
        beam.setColorAt(0.50, QColor(175, 252, 255, 175));
        beam.setColorAt(0.58, QColor(0, 238, 255, 58));
        beam.setColorAt(1.0, QColor(0, 238, 255, 0));
        p.fillRect(QRectF(bx - 64.0, r.top(), 128.0, r.height()), beam);
    }

    p.restore();

    // Animated marching neon cyan dashed border (solid luminous cyan when dragging or scanning)
    if (drag_active_ || scanning_) {
        p.setPen(QPen(QColor(0, 238, 255, 245), 2.0));
        p.setBrush(Qt::NoBrush);
        p.drawRoundedRect(r, kRadius, kRadius);
    } else {
        QPen dash_pen(hovered_ ? QColor(0, 230, 255, 240) : QColor(0, 204, 245, 175),
                      hovered_ ? 1.8 : 1.5, Qt::CustomDashLine);
        dash_pen.setDashPattern({7.0, 5.0});
        dash_pen.setDashOffset(dash_offset_);
        p.setPen(dash_pen);
        p.setBrush(Qt::NoBrush);
        p.drawRoundedRect(r, kRadius, kRadius);
    }

    // Crisp neon cyan corner HUD accents
    const qreal c = 9.0;
    p.setPen(QPen(QColor(0, 238, 255, hovered_ || drag_active_ ? 255 : 205), 2.2, Qt::SolidLine,
                  Qt::RoundCap));
    p.drawLine(QPointF(r.left() + 4.0, r.top() + 1.0), QPointF(r.left() + 4.0 + c, r.top() + 1.0));
    p.drawLine(QPointF(r.right() - 4.0 - c, r.top() + 1.0), QPointF(r.right() - 4.0, r.top() + 1.0));
    p.drawLine(QPointF(r.left() + 4.0, r.bottom() - 1.0),
               QPointF(r.left() + 4.0 + c, r.bottom() - 1.0));
    p.drawLine(QPointF(r.right() - 4.0 - c, r.bottom() - 1.0),
               QPointF(r.right() - 4.0, r.bottom() - 1.0));
}

// ---- WorkstationCard --------------------------------------------------------------

WorkstationCard::WorkstationCard(const QString& title, QWidget* parent) : QFrame(parent) {
    setObjectName(QStringLiteral("workstationCard"));

    if (!is_offscreen_platform()) {
        auto* shadow = new QGraphicsDropShadowEffect(this);
        shadow->setBlurRadius(22.0);
        shadow->setOffset(0.0, 4.0);
        shadow->setColor(QColor(0, 172, 224, 44));
        setGraphicsEffect(shadow);
    }

    auto* outer = new QVBoxLayout(this);
    outer->setContentsMargins(1, 1, 1, 1);
    outer->setSpacing(0);

    auto* header = new QFrame(this);
    header->setObjectName(QStringLiteral("workstationCardHeader"));
    header_layout_ = new QHBoxLayout(header);
    header_layout_->setContentsMargins(12, 7, 10, 7);
    header_layout_->setSpacing(8);

    // Glowing vertical neon cyan accent bar next to card title
    auto* accent = new QFrame(header);
    accent->setObjectName(QStringLiteral("cardAccentBar"));
    accent->setFixedSize(3, 14);
    header_layout_->addWidget(accent, 0, Qt::AlignVCenter);

    title_label_ = new QLabel(title, header);
    title_label_->setObjectName(QStringLiteral("cardTitle"));
    title_label_->setTextFormat(Qt::PlainText);

    badge_label_ = new QLabel(header);
    badge_label_->setObjectName(QStringLiteral("cardCountPill"));
    badge_label_->setTextFormat(Qt::PlainText);
    badge_label_->hide();

    header_layout_->addWidget(title_label_);
    header_layout_->addWidget(badge_label_);
    header_layout_->addStretch(1);

    outer->addWidget(header);

    auto* body_wrap = new QWidget(this);
    body_wrap->setAttribute(Qt::WA_TranslucentBackground, true);
    body_layout_ = new QVBoxLayout(body_wrap);
    body_layout_->setContentsMargins(12, 9, 12, 11);
    body_layout_->setSpacing(7);
    outer->addWidget(body_wrap, 1);
}

void WorkstationCard::setBadgeText(const QString& badge) {
    badge_label_->setText(badge);
    badge_label_->setVisible(!badge.isEmpty());
}

void WorkstationCard::addHeaderWidget(QWidget* widget) {
    if (widget != nullptr && header_layout_ != nullptr) {
        header_layout_->addWidget(widget);
    }
}

void WorkstationCard::enterEvent(QEnterEvent* event) {
    hovered_ = true;
    update();
    QFrame::enterEvent(event);
}

void WorkstationCard::leaveEvent(QEvent* event) {
    hovered_ = false;
    update();
    QFrame::leaveEvent(event);
}

void WorkstationCard::paintEvent(QPaintEvent*) {
    QPainter p(this);
    p.setRenderHint(QPainter::Antialiasing, true);

    const QRectF r = QRectF(rect()).adjusted(0.75, 0.75, -0.75, -0.75);
    constexpr qreal kRadius = 10.0;

    // Translucent frosted Arctic glass card fill
    QLinearGradient glass(r.topLeft(), r.bottomRight());
    glass.setColorAt(0.0, QColor(255, 255, 255, hovered_ ? 228 : 212));
    glass.setColorAt(0.65, QColor(248, 253, 255, hovered_ ? 216 : 200));
    glass.setColorAt(1.0, QColor(238, 251, 255, hovered_ ? 222 : 206));
    p.setPen(Qt::NoPen);
    p.setBrush(glass);
    p.drawRoundedRect(r, kRadius, kRadius);

    // Top-edge bright specular glass highlight
    QPainterPath clip;
    clip.addRoundedRect(r, kRadius, kRadius);
    p.save();
    p.setClipPath(clip);
    QLinearGradient top_sheen(r.topLeft(), QPointF(r.left(), r.top() + 30.0));
    top_sheen.setColorAt(0.0, QColor(255, 255, 255, 195));
    top_sheen.setColorAt(1.0, QColor(255, 255, 255, 0));
    p.fillRect(QRectF(r.left(), r.top(), r.width(), 30.0), top_sheen);
    p.restore();

    // Luminous neon cyan glass border (ignites brighter on hover)
    QLinearGradient rim(r.topLeft(), r.bottomRight());
    if (hovered_) {
        rim.setColorAt(0.0, QColor(0, 240, 255, 235));
        rim.setColorAt(0.5, QColor(125, 249, 255, 235));
        rim.setColorAt(1.0, QColor(0, 204, 245, 215));
    } else {
        rim.setColorAt(0.0, QColor(0, 224, 255, 145));
        rim.setColorAt(0.5, QColor(255, 255, 255, 220));
        rim.setColorAt(1.0, QColor(0, 198, 242, 130));
    }
    p.setPen(QPen(QBrush(rim), hovered_ ? 1.6 : 1.25));
    p.setBrush(Qt::NoBrush);
    p.drawRoundedRect(r, kRadius, kRadius);
}

}  // namespace mie::ui
