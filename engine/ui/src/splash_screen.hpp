// Animated Arctic Neon Glass splash screen featuring the Dexmond MIE Cyber Core artwork.
#pragma once

#include <QElapsedTimer>
#include <QKeyEvent>
#include <QMouseEvent>
#include <QPaintEvent>
#include <QPixmap>
#include <QTimer>
#include <QWidget>

namespace mie::ui {

class ArcticSplashScreen : public QWidget {
    Q_OBJECT

public:
    explicit ArcticSplashScreen(int duration_ms = 2200, QWidget* parent = nullptr);

    void start();
    void dismissNow();

signals:
    void finished();

protected:
    void paintEvent(QPaintEvent* event) override;
    void mousePressEvent(QMouseEvent* event) override;
    void keyPressEvent(QKeyEvent* event) override;

private slots:
    void onTick();

private:
    QPixmap core_pixmap_;
    QPixmap logo_pixmap_;
    QTimer frame_timer_;
    QElapsedTimer elapsed_;
    int duration_ms_ = 2200;
    double progress_ = 0.0;
    double phase_ = 0.0;
    bool completed_ = false;
};

}  // namespace mie::ui
