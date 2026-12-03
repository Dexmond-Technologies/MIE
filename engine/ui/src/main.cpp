// Dexmond MIE (mie-ui): Qt 6 Widgets window, animated neon-glass splash screen, and tray program.
#include <cstdio>
#include <memory>
#include <string>

#include <QApplication>
#include <QGuiApplication>

#include "arctic_theme.hpp"
#include "main_window.hpp"
#include "splash_screen.hpp"
#include "ui_strings.hpp"

int main(int argc, char** argv) {
    QApplication app(argc, argv);
    QApplication::setApplicationName(QString::fromUtf8(mie::ui::strings::kProductName));
    QApplication::setOrganizationName(QString::fromUtf8(mie::ui::strings::kSettingsOrg));
    QApplication::setWindowIcon(mie::ui::make_program_icon());
    // Closing the window hides it when a tray icon exists and quits when none exists;
    // MainWindow::closeEvent controls that behaviour explicitly.
    QApplication::setQuitOnLastWindowClosed(false);

    mie::ui::MainWindowOptions options;
    bool skip_splash = (QGuiApplication::platformName() == QStringLiteral("offscreen"));
    const QStringList args = QCoreApplication::arguments();
    for (qsizetype i = 1; i < args.size(); ++i) {
        const QString& arg = args.at(i);
        if (arg == QStringLiteral("--endpoint") && i + 1 < args.size()) {
            const QByteArray ep = args.at(++i).toUtf8();
            options.endpoint_override.assign(ep.constData(), static_cast<std::size_t>(ep.size()));
        } else if (arg == QStringLiteral("--no-splash")) {
            skip_splash = true;
        } else {
            std::fprintf(stderr, "%s\n", mie::ui::strings::kCliUsage);
            return 2;
        }
    }

    mie::ui::MainWindow window(std::move(options));
    std::unique_ptr<mie::ui::ArcticSplashScreen> splash;
    if (skip_splash) {
        window.show();
    } else {
        splash = std::make_unique<mie::ui::ArcticSplashScreen>(2200);
        QObject::connect(splash.get(), &mie::ui::ArcticSplashScreen::finished, &window, [&window]() {
            window.show();
            window.raise();
            window.activateWindow();
        });
        splash->start();
    }
    return QApplication::exec();
}
