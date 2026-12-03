#include "arctic_widgets.hpp"

#include <QDir>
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
    setMinimumHeight(54);
    setMaximumHeight(64);

    auto* row = new QHBoxLayout(this);
    row->setContentsMargins(14, 7, 14, 7);
    row->setSpacing(12);

    icon_label_ = new QLabel(this);
    icon_label_->setPixmap(make_drop_reticle_pixmap(32));
    icon_label_->setFixedSize(32, 32);
    icon_label_->setAlignment(Qt::AlignCenter);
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

void DropZoneWidget::setDragActive(bool active) {
    setProperty("dragActive", active);
    style()->unpolish(this);
    style()->polish(this);
    update();
}

WorkstationCard::WorkstationCard(const QString& title, QWidget* parent)
    : QFrame(parent) {
    setObjectName(QStringLiteral("workstationCard"));

    auto* outer = new QVBoxLayout(this);
    outer->setContentsMargins(0, 0, 0, 0);
    outer->setSpacing(0);

    auto* header = new QFrame(this);
    header->setObjectName(QStringLiteral("workstationCardHeader"));
    header_layout_ = new QHBoxLayout(header);
    header_layout_->setContentsMargins(12, 6, 10, 6);
    header_layout_->setSpacing(8);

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
    body_layout_ = new QVBoxLayout(body_wrap);
    body_layout_->setContentsMargins(11, 8, 11, 10);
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

}  // namespace mie::ui
