// Dexmond MIE (mie-ui): Qt 6 Widgets window, animated neon-glass splash screen, and tray program.
#include <cstdio>
#include <memory>
#include <string>

#include <QApplication>
#include <QGuiApplication>
#include <QMessageBox>
#include <QMetaObject>

#include "arctic_theme.hpp"
#include "main_window.hpp"
#include "single_instance.hpp"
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

    // One window per user: before the splash and before MainWindow (which may start the service),
    // so a second launch shows no window at all (owner bug B-7154; plan accepted by r-01, B-7158).
    std::string ui_endpoint_error;
    const mie::channel::Endpoint ui_endpoint = mie::ui::ui_endpoint_for(options.endpoint_override, ui_endpoint_error);
    mie::ui::InstanceClaim claim;
    if (ui_endpoint.name.empty()) {
        claim.role = mie::ui::InstanceRole::Unguarded;
        claim.detail = ui_endpoint_error;
    } else {
        claim = mie::ui::claim_single_instance(ui_endpoint);
    }
    switch (claim.role) {
        case mie::ui::InstanceRole::ShownExisting:
            std::fprintf(stderr, "%s\n", mie::ui::strings::kSecondLaunchShown);
            return 0;
        case mie::ui::InstanceRole::ExistingNotAnswering:
            std::fprintf(stderr, "%s (%s)\n", mie::ui::strings::kSecondLaunchNotAnswering, claim.detail.c_str());
            QMessageBox::warning(nullptr, QString::fromUtf8(mie::ui::strings::kProductName),
                                 QString::fromUtf8(mie::ui::strings::kAlreadyOpenNotAnsweringDialog));
            return 4;
        case mie::ui::InstanceRole::Unguarded:
            std::fprintf(stderr, "%s %s\n", mie::ui::strings::kSingleInstanceUnchecked, claim.detail.c_str());
            break;
        case mie::ui::InstanceRole::First:
            break;
    }

    // A show request may arrive before the window exists or while the splash runs. It is handled on
    // the GUI thread once the event loop runs; until the window is first shown it changes nothing,
    // because the window is about to show anyway.
    mie::ui::MainWindow* window_for_show = nullptr;
    bool window_shown = false;
    std::unique_ptr<mie::ui::InstanceListener> listener;
    if (claim.server != nullptr) {
        listener = std::make_unique<mie::ui::InstanceListener>(
            std::move(claim.server), [&window_for_show, &window_shown]() {
                QMetaObject::invokeMethod(
                    qApp,
                    [&window_for_show, &window_shown]() {
                        std::fprintf(stderr, "%s\n", mie::ui::strings::kShownBySecondLaunch);
                        std::fflush(stderr);
                        if (window_for_show != nullptr && window_shown) {
                            window_for_show->bringToFront();
                        }
                    },
                    Qt::QueuedConnection);
            });
    }

    int exit_code = 0;
    {
        mie::ui::MainWindow window(std::move(options));
        window_for_show = &window;
        std::unique_ptr<mie::ui::ArcticSplashScreen> splash;
        if (skip_splash) {
            window.show();
            window_shown = true;
        } else {
            splash = std::make_unique<mie::ui::ArcticSplashScreen>(2200);
            QObject::connect(splash.get(), &mie::ui::ArcticSplashScreen::finished, &window,
                             [&window, &window_shown]() {
                                 window.show();
                                 window.raise();
                                 window.activateWindow();
                                 window_shown = true;
                             });
            splash->start();
        }
        exit_code = QApplication::exec();
        // Stop listening before the window goes (r-01 F2): from here a new launch finds the endpoint
        // free and opens its own window, instead of being told "shown" by a window that is closing.
        listener.reset();  // joins the listener thread; show requests posted after exec() never run
        window_for_show = nullptr;
    }
    return exit_code;
}
