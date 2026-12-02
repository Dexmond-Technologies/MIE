// Reusable Arctic Intelligence widgets: path-only DropZoneWidget and structured WorkstationCard.
#pragma once

#include <QDragEnterEvent>
#include <QDragLeaveEvent>
#include <QDropEvent>
#include <QFrame>
#include <QHBoxLayout>
#include <QLabel>
#include <QMouseEvent>
#include <QVBoxLayout>
#include <QWidget>

namespace mie::ui {

// Compact drag-and-drop surface that extracts local file paths ONLY (never opens, stats, or reads files).
class DropZoneWidget : public QFrame {
    Q_OBJECT

public:
    explicit DropZoneWidget(const QString& primary_text,
                            const QString& secondary_text,
                            QWidget* parent = nullptr);

signals:
    void filePathDropped(const QString& path);
    void activated();

protected:
    void dragEnterEvent(QDragEnterEvent* event) override;
    void dragLeaveEvent(QDragLeaveEvent* event) override;
    void dropEvent(QDropEvent* event) override;
    void mouseReleaseEvent(QMouseEvent* event) override;

private:
    void setDragActive(bool active);

    QLabel* icon_label_ = nullptr;
    QLabel* primary_label_ = nullptr;
    QLabel* secondary_label_ = nullptr;
};

// Always-visible structured desktop workstation card with technical header, optional badge and action widget.
class WorkstationCard : public QFrame {
    Q_OBJECT

public:
    explicit WorkstationCard(const QString& title, QWidget* parent = nullptr);

    void setBadgeText(const QString& badge);
    void addHeaderWidget(QWidget* widget);
    QVBoxLayout* bodyLayout() const { return body_layout_; }

private:
    QLabel* title_label_ = nullptr;
    QLabel* badge_label_ = nullptr;
    QHBoxLayout* header_layout_ = nullptr;
    QVBoxLayout* body_layout_ = nullptr;
};

}  // namespace mie::ui
