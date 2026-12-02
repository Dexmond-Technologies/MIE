// White Arctic / Neon Cyan visual theme and geometric Dexmond mark for mie-ui.
#pragma once

#include <QIcon>
#include <QPixmap>
#include <QString>

namespace mie::ui {

// Crisp high-DPI geometric Dexmond emblem painted in deep navy with neon cyan accent.
QPixmap make_dexmond_logo_pixmap(int size);

// Window and system tray icon built from the geometric Dexmond mark.
QIcon make_program_icon();

// Crisp geometric file-inspection drop reticle icon in neon cyan and navy.
QPixmap make_drop_reticle_pixmap(int size);

// Complete White Arctic Qt stylesheet (pure white background, light arctic surfaces, neon cyan edges).
QString arctic_stylesheet();

}  // namespace mie::ui
