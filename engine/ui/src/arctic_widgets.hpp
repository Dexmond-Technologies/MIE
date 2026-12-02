// Reusable White Arctic widgets: path-only DropZoneWidget and inline CollapsibleSection.
#pragma once

#include <QDragEnterEvent>
#include <QDragLeaveEvent>
#include <QDropEvent>
#include <QFrame>
#include <QLabel>
#include <QMouseEvent>
#include <QPushButton>
#include <QVBoxLayout>
#include <QWidget>

namespace mie::ui {

// Drag-and-drop surface that extracts local file paths ONLY (never opens, stats, or reads files).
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

// Compact inline expandable section (replaces multi-tab chrome on the single-page layout).
class CollapsibleSection : public QFrame {
    Q_OBJECT

public:
    explicit CollapsibleSection(const QString& title, QWidget* parent = nullptr);

    void setBodyWidget(QWidget* body);
    void setExpanded(bool expanded);
    bool isExpanded() const { return expanded_; }
    void setBadgeText(const QString& badge);
    QPushButton* headerButton() const { return header_button_; }

signals:
    void expandedChanged(bool expanded);

private:
    void updateHeaderText();

    QString base_title_;
    QString badge_text_;
    bool expanded_ = false;
    QPushButton* header_button_ = nullptr;
    QWidget* body_container_ = nullptr;
    QVBoxLayout* body_layout_ = nullptr;
};

}  // namespace mie::ui
