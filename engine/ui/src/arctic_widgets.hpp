// Reusable Arctic Neon Glass widgets: ArcticGlassCanvas, NeonGlassHeader, DropZoneWidget, WorkstationCard.
#pragma once

#include <QDragEnterEvent>
#include <QDragLeaveEvent>
#include <QDropEvent>
#include <QEnterEvent>
#include <QEvent>
#include <QFrame>
#include <QHBoxLayout>
#include <QLabel>
#include <QMouseEvent>
#include <QPaintEvent>
#include <QTimer>
#include <QVBoxLayout>
#include <QWidget>

namespace mie::ui {

// Ambient icy-arctic glass backdrop with radial electric-cyan light blooms and precision micro-grid.
class ArcticGlassCanvas : public QWidget {
    Q_OBJECT

public:
    explicit ArcticGlassCanvas(QWidget* parent = nullptr);

protected:
    void paintEvent(QPaintEvent* event) override;
};

// Translucent frosted glass header bar with continuous animated electric-cyan light shimmer.
class NeonGlassHeader : public QFrame {
    Q_OBJECT

public:
    explicit NeonGlassHeader(QWidget* parent = nullptr);

protected:
    void paintEvent(QPaintEvent* event) override;

private:
    QTimer shimmer_timer_;
    qreal beam_pos_ = 0.0;
};

// Compact drag-and-drop neon glass surface that extracts local file paths ONLY (never opens, stats, or reads files).
class DropZoneWidget : public QFrame {
    Q_OBJECT

public:
    explicit DropZoneWidget(const QString& primary_text,
                            const QString& secondary_text,
                            QWidget* parent = nullptr);

    void setScanning(bool scanning);

signals:
    void filePathDropped(const QString& path);
    void activated();

protected:
    void dragEnterEvent(QDragEnterEvent* event) override;
    void dragLeaveEvent(QDragLeaveEvent* event) override;
    void dropEvent(QDropEvent* event) override;
    void mouseReleaseEvent(QMouseEvent* event) override;
    void enterEvent(QEnterEvent* event) override;
    void leaveEvent(QEvent* event) override;
    void paintEvent(QPaintEvent* event) override;

private:
    void setDragActive(bool active);
    void updateAnimationTimer();

    QLabel* icon_label_ = nullptr;
    QLabel* primary_label_ = nullptr;
    QLabel* secondary_label_ = nullptr;
    QTimer anim_timer_;
    qreal dash_offset_ = 0.0;
    qreal sweep_pos_ = 0.0;
    bool hovered_ = false;
    bool drag_active_ = false;
    bool scanning_ = false;
};

// Always-visible frosted neon-glass workstation card with specular highlight, cyan glow border, and header.
class WorkstationCard : public QFrame {
    Q_OBJECT

public:
    explicit WorkstationCard(const QString& title, QWidget* parent = nullptr);

    void setBadgeText(const QString& badge);
    void addHeaderWidget(QWidget* widget);
    QVBoxLayout* bodyLayout() const { return body_layout_; }

protected:
    void enterEvent(QEnterEvent* event) override;
    void leaveEvent(QEvent* event) override;
    void paintEvent(QPaintEvent* event) override;

private:
    QLabel* title_label_ = nullptr;
    QLabel* badge_label_ = nullptr;
    QHBoxLayout* header_layout_ = nullptr;
    QVBoxLayout* body_layout_ = nullptr;
    bool hovered_ = false;
};

}  // namespace mie::ui
