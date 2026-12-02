#include "arctic_widgets.hpp"

#include <QMimeData>
#include <QStyle>
#include <QUrl>

#include "arctic_theme.hpp"

namespace mie::ui {

DropZoneWidget::DropZoneWidget(const QString& primary_text,
                               const QString& secondary_text,
                               QWidget* parent)
    : QFrame(parent) {
    setObjectName(QStringLiteral("dropZone"));
    setAcceptDrops(true);
    setCursor(Qt::PointingHandCursor);
    setMinimumHeight(124);

    auto* layout = new QVBoxLayout(this);
    layout->setContentsMargins(20, 18, 20, 18);
    layout->setSpacing(6);
    layout->setAlignment(Qt::AlignCenter);

    icon_label_ = new QLabel(this);
    icon_label_->setPixmap(make_drop_reticle_pixmap(38));
    icon_label_->setAlignment(Qt::AlignCenter);
    icon_label_->setAttribute(Qt::WA_TransparentForMouseEvents);

    primary_label_ = new QLabel(primary_text, this);
    primary_label_->setObjectName(QStringLiteral("dropPrimary"));
    primary_label_->setTextFormat(Qt::PlainText);
    primary_label_->setAlignment(Qt::AlignCenter);
    primary_label_->setAttribute(Qt::WA_TransparentForMouseEvents);

    secondary_label_ = new QLabel(secondary_text, this);
    secondary_label_->setObjectName(QStringLiteral("dropSecondary"));
    secondary_label_->setTextFormat(Qt::PlainText);
    secondary_label_->setAlignment(Qt::AlignCenter);
    secondary_label_->setAttribute(Qt::WA_TransparentForMouseEvents);

    layout->addWidget(icon_label_);
    layout->addWidget(primary_label_);
    layout->addWidget(secondary_label_);
}

void DropZoneWidget::setDragActive(bool active) {
    setProperty("dragActive", active);
    style()->unpolish(this);
    style()->polish(this);
    update();
}

void DropZoneWidget::dragEnterEvent(QDragEnterEvent* event) {
    if (event->mimeData() != nullptr && event->mimeData()->hasUrls()) {
        for (const QUrl& url : event->mimeData()->urls()) {
            if (url.isLocalFile() && !url.toLocalFile().isEmpty()) {
                event->acceptProposedAction();
                setDragActive(true);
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
                const QString local_path = url.toLocalFile();
                if (!local_path.isEmpty()) {
                    // Path text ONLY: never open, stat, or touch the dropped file.
                    event->acceptProposedAction();
                    emit filePathDropped(local_path);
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
    }
    QFrame::mouseReleaseEvent(event);
}

CollapsibleSection::CollapsibleSection(const QString& title, QWidget* parent)
    : QFrame(parent),
      base_title_(title) {
    setObjectName(QStringLiteral("collapsibleFrame"));

    auto* outer = new QVBoxLayout(this);
    outer->setContentsMargins(0, 0, 0, 0);
    outer->setSpacing(0);

    header_button_ = new QPushButton(this);
    header_button_->setObjectName(QStringLiteral("collapsibleHeader"));
    header_button_->setCursor(Qt::PointingHandCursor);
    header_button_->setFocusPolicy(Qt::StrongFocus);
    connect(header_button_, &QPushButton::clicked, this, [this]() {
        setExpanded(!expanded_);
    });
    outer->addWidget(header_button_);

    body_container_ = new QWidget(this);
    body_layout_ = new QVBoxLayout(body_container_);
    body_layout_->setContentsMargins(14, 12, 14, 14);
    body_layout_->setSpacing(8);
    body_container_->setVisible(false);
    outer->addWidget(body_container_);

    updateHeaderText();
}

void CollapsibleSection::setBodyWidget(QWidget* body) {
    if (body != nullptr) {
        body->setParent(body_container_);
        body_layout_->addWidget(body);
    }
}

void CollapsibleSection::setExpanded(bool expanded) {
    if (expanded_ == expanded) {
        return;
    }
    expanded_ = expanded;
    body_container_->setVisible(expanded_);
    updateHeaderText();
    emit expandedChanged(expanded_);
}

void CollapsibleSection::setBadgeText(const QString& badge) {
    badge_text_ = badge;
    updateHeaderText();
}

void CollapsibleSection::updateHeaderText() {
    const QString chevron = expanded_ ? QStringLiteral("\u25BE  ") : QStringLiteral("\u25B8  ");
    if (badge_text_.isEmpty()) {
        header_button_->setText(chevron + base_title_);
    } else {
        header_button_->setText(chevron + base_title_ + QStringLiteral("  (") + badge_text_ + QStringLiteral(")"));
    }
}

}  // namespace mie::ui
