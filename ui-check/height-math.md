# v1.5.3 layout height verification (CSS box math; headless Chrome blocked in VM by WebGL domain policy)

Card height (px): padding 10+10, top row 22 + margin 6, textarea 38,
select row 6+30, buttons row 6+30, forward 7+7+30, status 6+17 = 225
Grid: 2 rows x 225 + gap 10 + padding 10+8 = 478
Header: padding 10+2 + content 30 = 42
Footer: ~17 + padding 10 = 27
Total page height ~= 547px

Fits: 1920x1080 (viewport ~950 with chrome) with ~400px spare;
1366x768 (viewport ~660) with ~110px spare. No vertical scroll either.
Before (v1.5.2): card ~330px (taller textarea, forward status line,
on/off status, larger paddings), 2 rows + 2-line header + footer ~= 800px+
-> scrolled at 768, tight at 1080 with browser chrome/taskbar.
