#include "splash_screen.hpp"

#include <algorithm>
#include <cmath>

#include <QApplication>
#include <QFont>
#include <QGuiApplication>
#include <QLinearGradient>
#include <QPainter>
#include <QPainterPath>
#include <QPen>
#include <QRadialGradient>
#include <QScreen>

#include "arctic_theme.hpp"
#include "ui_strings.hpp"

namespace mie::ui {

namespace {

constexpr int kSplashWidth = 700;
constexpr int kSplashHeight = 400;
constexpr double kPi = 3.14159265358979323846;

double ease_out_cubic(double t) {
    const double u = 1.0 - std::clamp(t, 0.0, 1.0);
    return 1.0 - (u * u * u);
}

QString stage_status_text(double progress) {
    if (progress < 0.34) {
        return QStringLiteral("Initializing Arctic Neon Glass...");
    }
    if (progress < 0.68) {
        return QStringLiteral("Binding local IPC channel...");
    }
    if (progress < 0.92) {
        return QStringLiteral("Preparing isolated workers...");
    }
    return QStringLiteral("Launching MIE workstation...");
}

}  // namespace

ArcticSplashScreen::ArcticSplashScreen(int duration_ms, QWidget* parent)
    : QWidget(parent,
              Qt::SplashScreen | Qt::FramelessWindowHint | Qt::WindowStaysOnTopHint),
      frame_timer_(this),
      duration_ms_(std::max(600, duration_ms)) {
    setAttribute(Qt::WA_TranslucentBackground, true);
    setAttribute(Qt::WA_DeleteOnClose, false);
    setFixedSize(kSplashWidth, kSplashHeight);
    setCursor(Qt::PointingHandCursor);

    const QImage splash_img = load_splash_artwork();
    if (!splash_img.isNull()) {
        core_pixmap_ = QPixmap::fromImage(splash_img);
    }
    logo_pixmap_ = make_dexmond_logo_pixmap(42);

    if (const QScreen* screen = QGuiApplication::primaryScreen(); screen != nullptr) {
        const QRect avail = screen->availableGeometry();
        move(avail.center().x() - (width() / 2), avail.center().y() - (height() / 2));
    }

    frame_timer_.setInterval(16);
    connect(&frame_timer_, &QTimer::timeout, this, &ArcticSplashScreen::onTick);
}

void ArcticSplashScreen::start() {
    completed_ = false;
    progress_ = 0.0;
    phase_ = 0.0;
    elapsed_.restart();
    setWindowOpacity(0.0);
    show();
    raise();
    frame_timer_.start();
}

void ArcticSplashScreen::dismissNow() {
    if (completed_) {
        return;
    }
    completed_ = true;
    frame_timer_.stop();
    hide();
    emit finished();
}

void ArcticSplashScreen::mousePressEvent(QMouseEvent* event) {
    event->accept();
    dismissNow();
}

void ArcticSplashScreen::keyPressEvent(QKeyEvent* event) {
    if (event->key() == Qt::Key_Escape || event->key() == Qt::Key_Return ||
        event->key() == Qt::Key_Enter || event->key() == Qt::Key_Space) {
        event->accept();
        dismissNow();
        return;
    }
    QWidget::keyPressEvent(event);
}

void ArcticSplashScreen::onTick() {
    const qint64 ms = elapsed_.elapsed();
    progress_ = std::clamp(static_cast<double>(ms) / static_cast<double>(duration_ms_), 0.0, 1.0);
    phase_ = static_cast<double>(ms) / 1000.0;

    // Smooth fade-in (first 260 ms) and smooth fade-out (last 280 ms)
    const double fade_in = std::clamp(static_cast<double>(ms) / 260.0, 0.0, 1.0);
    const qint64 remaining = static_cast<qint64>(duration_ms_) - ms;
    const double fade_out =
        remaining < 280 ? std::clamp(static_cast<double>(remaining) / 280.0, 0.0, 1.0) : 1.0;
    setWindowOpacity(std::min(fade_in, fade_out));

    update();
    if (ms >= duration_ms_) {
        dismissNow();
    }
}

void ArcticSplashScreen::paintEvent(QPaintEvent*) {
    QPainter p(this);
    p.setRenderHint(QPainter::Antialiasing, true);
    p.setRenderHint(QPainter::SmoothPixmapTransform, true);

    const QRectF outer_rect = QRectF(rect()).adjusted(10.0, 10.0, -10.0, -10.0);
    constexpr qreal kRadius = 18.0;

    // Multi-pass outer neon cyan halo glow
    for (int i = 4; i >= 1; --i) {
        const qreal spread = static_cast<qreal>(i) * 2.2;
        const int alpha = 12 + (5 - i) * 14;
        QPainterPath halo;
        halo.addRoundedRect(outer_rect.adjusted(-spread, -spread, spread, spread),
                            kRadius + spread * 0.5, kRadius + spread * 0.5);
        p.setPen(Qt::NoPen);
        p.setBrush(QColor(0, 232, 255, alpha));
        p.drawPath(halo);
    }

    // Clip all interior layers cleanly inside the frosted glass card
    QPainterPath card_clip;
    card_clip.addRoundedRect(outer_rect, kRadius, kRadius);
    p.save();
    p.setClipPath(card_clip);

    // Base deep cyber-glass backdrop
    QLinearGradient bg(outer_rect.topLeft(), outer_rect.bottomRight());
    bg.setColorAt(0.0, QColor(7, 20, 36, 246));
    bg.setColorAt(0.52, QColor(10, 34, 58, 244));
    bg.setColorAt(1.0, QColor(14, 52, 82, 242));
    p.fillRect(outer_rect, bg);

    // ---- LEFT HERO: Animated Neon Cyan Cyber Core (mie_splash.png) ----
    const QRectF art_rect(outer_rect.left(), outer_rect.top(), 356.0, outer_rect.height());
    if (!core_pixmap_.isNull()) {
        p.save();
        p.setClipRect(art_rect);

        // Dynamic breathing zoom + gentle optical drift
        const double zoom = 1.04 + 0.055 * ease_out_cubic(progress_) + 0.014 * std::sin(phase_ * 3.0);
        const qreal side = std::max(art_rect.width(), art_rect.height()) * zoom;
        const qreal dx = 4.0 * std::sin(phase_ * 1.9);
        const qreal dy = 3.0 * std::cos(phase_ * 1.5);
        const QRectF img_target(art_rect.center().x() - side * 0.5 + dx,
                                art_rect.center().y() - side * 0.5 + dy,
                                side, side);
        p.drawPixmap(img_target.toRect(), core_pixmap_);

        // Subtle cyan energy glaze to harmonize core luminance
        QRadialGradient core_glow(art_rect.center(), art_rect.width() * 0.56);
        const int pulse_alpha = static_cast<int>(28.0 + 20.0 * (0.5 + 0.5 * std::sin(phase_ * 4.5)));
        core_glow.setColorAt(0.0, QColor(0, 244, 255, pulse_alpha));
        core_glow.setColorAt(0.65, QColor(0, 185, 235, 16));
        core_glow.setColorAt(1.0, QColor(6, 20, 36, 130));
        p.fillRect(art_rect, core_glow);

        // Dual counter-rotating translucent neon HUD rings
        const QPointF c = art_rect.center();
        const qreal r_outer = 136.0;
        const qreal r_inner = 104.0;
        const qreal angle_cw = phase_ * 42.0;
        const qreal angle_ccw = -phase_ * 64.0;

        p.save();
        p.translate(c);
        p.rotate(angle_cw);
        QPen outer_ring_pen(QColor(0, 240, 255, 155), 1.8, Qt::CustomDashLine);
        outer_ring_pen.setDashPattern({18.0, 10.0, 5.0, 10.0});
        p.setPen(outer_ring_pen);
        p.setBrush(Qt::NoBrush);
        p.drawEllipse(QPointF(0.0, 0.0), r_outer, r_outer);
        p.restore();

        p.save();
        p.translate(c);
        p.rotate(angle_ccw);
        QPen inner_ring_pen(QColor(135, 250, 255, 175), 1.4, Qt::CustomDashLine);
        inner_ring_pen.setDashPattern({10.0, 14.0});
        p.setPen(inner_ring_pen);
        p.drawEllipse(QPointF(0.0, 0.0), r_inner, r_inner);
        // 4 bright cyan cardinal HUD ticks
        p.setPen(QPen(QColor(0, 245, 255, 220), 2.0));
        for (int k = 0; k < 4; ++k) {
            const double a = (static_cast<double>(k) * kPi) * 0.5;
            p.drawLine(QPointF(std::cos(a) * (r_inner - 7.0), std::sin(a) * (r_inner - 7.0)),
                       QPointF(std::cos(a) * (r_inner + 7.0), std::sin(a) * (r_inner + 7.0)));
        }
        p.restore();

        // Sweeping electric cyan horizontal laser scanline
        const double scan_cycle = std::fmod(phase_ * 0.72, 1.0);
        const qreal scan_y = art_rect.top() + scan_cycle * art_rect.height();
        QLinearGradient beam_grad(QPointF(art_rect.left(), scan_y - 26.0),
                                  QPointF(art_rect.left(), scan_y + 26.0));
        beam_grad.setColorAt(0.0, QColor(0, 240, 255, 0));
        beam_grad.setColorAt(0.45, QColor(0, 240, 255, 42));
        beam_grad.setColorAt(0.50, QColor(190, 252, 255, 210));
        beam_grad.setColorAt(0.55, QColor(0, 240, 255, 42));
        beam_grad.setColorAt(1.0, QColor(0, 240, 255, 0));
        p.fillRect(QRectF(art_rect.left(), scan_y - 26.0, art_rect.width(), 52.0), beam_grad);

        // Right-edge blend feather into frosted glass telemetry panel
        QLinearGradient edge_fade(QPointF(art_rect.right() - 56.0, 0.0),
                                  QPointF(art_rect.right(), 0.0));
        edge_fade.setColorAt(0.0, QColor(11, 35, 59, 0));
        edge_fade.setColorAt(1.0, QColor(11, 35, 59, 235));
        p.fillRect(QRectF(art_rect.right() - 56.0, art_rect.top(), 56.0, art_rect.height()),
                   edge_fade);

        p.restore();
    }

    // ---- RIGHT PANEL: Translucent Arctic Frosted Glass Telemetry ----
    const QRectF right_rect(art_rect.right(), outer_rect.top(),
                            outer_rect.right() - art_rect.right(), outer_rect.height());
    QLinearGradient glass_panel(right_rect.topLeft(), right_rect.bottomRight());
    glass_panel.setColorAt(0.0, QColor(235, 250, 255, 232));
    glass_panel.setColorAt(0.55, QColor(220, 246, 255, 224));
    glass_panel.setColorAt(1.0, QColor(204, 241, 255, 234));
    p.fillRect(right_rect, glass_panel);

    // Subtle glass specular diagonal reflection on right panel
    QLinearGradient glass_sheen(right_rect.topLeft(), right_rect.center());
    glass_sheen.setColorAt(0.0, QColor(255, 255, 255, 130));
    glass_sheen.setColorAt(0.5, QColor(255, 255, 255, 25));
    glass_sheen.setColorAt(1.0, QColor(255, 255, 255, 0));
    p.fillRect(right_rect, glass_sheen);

    // Vertical luminous cyan glass divider
    QLinearGradient div_grad(QPointF(art_rect.right(), outer_rect.top()),
                             QPointF(art_rect.right(), outer_rect.bottom()));
    div_grad.setColorAt(0.0, QColor(0, 238, 255, 60));
    div_grad.setColorAt(0.5, QColor(0, 244, 255, 240));
    div_grad.setColorAt(1.0, QColor(0, 238, 255, 60));
    p.setPen(QPen(QBrush(div_grad), 1.8));
    p.drawLine(QPointF(art_rect.right(), outer_rect.top() + 12.0),
               QPointF(art_rect.right(), outer_rect.bottom() - 12.0));

    const qreal rx = right_rect.left() + 26.0;
    const qreal rw = right_rect.width() - 52.0;

    // Original Dexmond favicon medallion with neon cyan ring
    const QRectF med_rect(rx, right_rect.top() + 34.0, 56.0, 56.0);
    p.setPen(QPen(QColor(0, 212, 248, 220), 2.0));
    p.setBrush(QColor(255, 255, 255, 235));
    p.drawRoundedRect(med_rect, 12.0, 12.0);
    if (!logo_pixmap_.isNull()) {
        p.drawPixmap(static_cast<int>(med_rect.center().x()) - logo_pixmap_.width() / 2,
                     static_cast<int>(med_rect.center().y()) - logo_pixmap_.height() / 2,
                     logo_pixmap_);
    }

    // Version neon glass pill next to medallion
    const QRectF ver_pill(med_rect.right() + 14.0, med_rect.top() + 14.0, 62.0, 26.0);
    p.setPen(QPen(QColor(0, 200, 242, 210), 1.3));
    p.setBrush(QColor(0, 224, 255, 36));
    p.drawRoundedRect(ver_pill, 6.0, 6.0);
    QFont pill_font(QStringLiteral("Inter"), 9, QFont::Bold);
    p.setFont(pill_font);
    p.setPen(QColor(4, 102, 132));
    p.drawText(ver_pill, Qt::AlignCenter, QStringLiteral("V1.0"));

    // Brand Title
    QFont title_font(QStringLiteral("Inter"), 18, QFont::Black);
    title_font.setLetterSpacing(QFont::AbsoluteSpacing, 1.5);
    p.setFont(title_font);
    p.setPen(QColor(9, 34, 58));
    p.drawText(QRectF(rx, med_rect.bottom() + 20.0, rw, 30.0),
               Qt::AlignLeft | Qt::AlignVCenter,
               QString::fromUtf8(strings::kHeaderBrand));

    // Subtitle
    QFont sub_font(QStringLiteral("Inter"), 10, QFont::DemiBold);
    p.setFont(sub_font);
    p.setPen(QColor(25, 92, 122));
    p.drawText(QRectF(rx, med_rect.bottom() + 50.0, rw, 22.0),
               Qt::AlignLeft | Qt::AlignVCenter,
               QString::fromUtf8(strings::kHeaderSubtitle));

    // Technical architecture glass pills
    const QStringList chips = {
        QStringLiteral("C++20 ENGINE"),
        QStringLiteral("ISOLATED WORKERS"),
        QStringLiteral("QT 6 GLASS"),
    };
    QFont chip_font(QStringLiteral("Inter"), 8, QFont::Bold);
    p.setFont(chip_font);
    qreal cx = rx;
    qreal cy = med_rect.bottom() + 86.0;
    for (const QString& chip : chips) {
        const QFontMetrics fm(chip_font);
        const qreal cw = static_cast<qreal>(fm.horizontalAdvance(chip)) + 16.0;
        if (cx + cw > rx + rw) {
            cx = rx;
            cy += 28.0;
        }
        const QRectF chip_rect(cx, cy, cw, 22.0);
        p.setPen(QPen(QColor(0, 198, 240, 145), 1.0));
        p.setBrush(QColor(255, 255, 255, 195));
        p.drawRoundedRect(chip_rect, 5.0, 5.0);
        p.setPen(QColor(11, 56, 84));
        p.drawText(chip_rect, Qt::AlignCenter, chip);
        cx += cw + 7.0;
    }

    // Dynamic animated neon cyan progress track
    const qreal bar_y = right_rect.bottom() - 78.0;
    const QRectF track_rect(rx, bar_y, rw, 8.0);
    p.setPen(QPen(QColor(0, 200, 242, 125), 1.0));
    p.setBrush(QColor(255, 255, 255, 185));
    p.drawRoundedRect(track_rect, 4.0, 4.0);

    const double visual_progress = ease_out_cubic(progress_);
    const qreal fill_w = std::max<qreal>(12.0, rw * visual_progress);
    const QRectF fill_rect(rx, bar_y, fill_w, 8.0);
    QLinearGradient fill_grad(fill_rect.topLeft(), fill_rect.topRight());
    fill_grad.setColorAt(0.0, QColor(0, 168, 226));
    fill_grad.setColorAt(0.7, QColor(0, 228, 255));
    fill_grad.setColorAt(1.0, QColor(175, 252, 255));
    p.setPen(Qt::NoPen);
    p.setBrush(fill_grad);
    p.drawRoundedRect(fill_rect, 4.0, 4.0);

    // Glowing comet flare at progress leading edge
    const QPointF tip(rx + fill_w, bar_y + 4.0);
    QRadialGradient flare(tip, 14.0);
    flare.setColorAt(0.0, QColor(200, 254, 255, 230));
    flare.setColorAt(0.45, QColor(0, 232, 255, 120));
    flare.setColorAt(1.0, QColor(0, 232, 255, 0));
    p.setBrush(flare);
    p.drawEllipse(tip, 14.0, 14.0);

    // Live stage status text & percent
    QFont status_font(QStringLiteral("Inter"), 9, QFont::Medium);
    p.setFont(status_font);
    p.setPen(QColor(28, 66, 92));
    p.drawText(QRectF(rx, bar_y + 15.0, rw - 38.0, 20.0),
               Qt::AlignLeft | Qt::AlignVCenter,
               stage_status_text(progress_));

    QFont pct_font(QStringLiteral("Inter"), 9, QFont::Bold);
    p.setFont(pct_font);
    p.setPen(QColor(0, 136, 178));
    p.drawText(QRectF(rx + rw - 38.0, bar_y + 15.0, 38.0, 20.0),
               Qt::AlignRight | Qt::AlignVCenter,
               QString::number(static_cast<int>(std::round(visual_progress * 100.0))) +
                   QStringLiteral("%"));

    // Subtle footer attribution
    QFont foot_font(QStringLiteral("Inter"), 8, QFont::Medium);
    p.setFont(foot_font);
    p.setPen(QColor(82, 118, 140));
    p.drawText(QRectF(rx, right_rect.bottom() - 32.0, rw, 18.0),
               Qt::AlignLeft | Qt::AlignVCenter,
               QStringLiteral("Dexmond Technologies  •  Click to continue"));

    p.restore();  // release card_clip

    // Crisp luminous neon cyan outer glass rim with traveling shimmer
    QLinearGradient rim_grad(outer_rect.topLeft(), outer_rect.bottomRight());
    const double shimmer = 0.5 + 0.5 * std::sin(phase_ * 3.6);
    rim_grad.setColorAt(0.0, QColor(0, 240, 255, 225));
    rim_grad.setColorAt(std::clamp(0.2 + 0.6 * shimmer, 0.05, 0.95), QColor(195, 254, 255, 255));
    rim_grad.setColorAt(1.0, QColor(0, 194, 238, 220));
    p.setPen(QPen(QBrush(rim_grad), 2.0));
    p.setBrush(Qt::NoBrush);
    p.drawRoundedRect(outer_rect, kRadius, kRadius);
}

}  // namespace mie::ui
