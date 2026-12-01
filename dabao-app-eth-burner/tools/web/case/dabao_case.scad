// Case for the Baochip-1x "Dabao" board.  OpenSCAD source, all sizes in mm.
//
// Coordinates: looking down on the component side with the USB connector at
// the top, x runs left to right (0..21) and y runs from the RESET end (0) to
// the USB end (41).  z = 0 is the underside of the case.
//
// Pick what to build with "part":
//   base, lid, fit_test          printable parts, already in print orientation
//   asm_base, asm_lid, asm_board, asm_metal   parts in assembled position (pictures)
part = "asm_all";

// ---------------------------------------------------------------- board ---
// From dabao_v3c.kicad_pcb (silkscreen "v3e 02/26"), baochip/dabao @ fa4b278.
board_w = 21.0;            // Edge.Cuts
board_l = 41.0;            // Edge.Cuts
board_t = 1.6;             // board setup "thickness"
usb_x = 10.525;            // J1 centre line
usb_shell_w = 8.94;        // J1 fab outline
usb_shell_len = 7.35;      // J1 fab outline
usb_overhang = 1.16;       // how far J1 sticks out past the board end
usb_shell_h = 3.26;        // NOT in the board file: HRO TYPE-C-31-M-12 datasheet value, to be checked
prog_xy = [6.5, 29.7];     // SW2, silkscreen "PROG"
reset_xy = [10.525, 3.15]; // SW1, silkscreen "RESET"
sw_size = 5.1;             // XKB TS-1187A-B-B-B body (LCSC C528026)
sw_h = 1.6;                // same part, height above the board
pb1_y = 11.69;             // pad 29 (PB1), on the right-hand edge x = 21
pad_w = 1.7;               // pad size along the edge
pad_len = 2.46;            // bare copper from the edge inwards
holes = [[4.3, 2.0], [16.7, 2.0], [4.3, 39.025], [16.7, 39.025]];
hole_d = 2.2;              // M2 mounting holes (not used by the case)

// ------------------------------------------------------------------ fit ---
// Change these if the test print is too tight or too loose.
fit = 0.30;        // gap between the board edge and the case wall, each side
lip_fit = 0.12;    // gap between the lid's inner lips and the case wall
hold_gap = 0.10;   // gap between the lid's lips and the top of the board
nub_gap = 0.15;    // gap between a button finger and the switch below it
snap_h = 0.50;     // height of the latch ridge that keeps the lid on (0 = none)
snap_drop = 0.10;  // how much lower the groove sits than the ridge
snap_hook = 0.4;   // steepness of the holding face: 1 = gentle click, 0.2 = firm latch

// ----------------------------------------------------------------- case ---
wall = 1.6;
floor_t = 1.2;
under = 1.0;       // space under the board (USB shell legs, solder)
head = 3.6;        // space above the board (USB shell is the tallest part)
top_t = 1.6;       // lid plate thickness
corner_r = 2.0;
ledge_w = 1.0;     // width of the shelf the board's long edges rest on
lip_t = 1.2;

usb_margin = 0.4;      // gap around the metal USB shell
usb_plug_w = 13.2;     // room for the plastic body of a USB-C plug
usb_plug_h = 7.2;

touch_w = 7.0;         // width of the touch window at board level
touch_flare = 0.6;     // how fast the window widens towards the top
touch_depth = 4.0;     // how far the window reaches in from the board edge
touch_drop = 0.4;      // the case wall stops this far below the board top

tab_w = 7.0;           // button finger width
tab_len = 13.0;
tab_tip = 2.75;        // switch centre to the free end of the finger
slot_w = 0.8;
hinge_len = 4.0;
hinge_t = 0.8;
nub_d = 3.0;
dish = 0.8;            // bevel around each button finger

label_depth = 0.6;
label_size = 3.2;      // letter height of PROG, RESET and the name underneath
edge_bevel = 0.6;      // bevel on the bottom edge of the base and the top edge of the lid
loop_on = true;        // keyring loop on the RESET-end corner of the base
loop_hole = 4.0;       // hole for a key ring or cord
loop_rim = 2.2;        // plastic around that hole
loop_t = 3.0;          // loop thickness
name_on = true;        // name sunk into the underside of the base
name_line1 = "BLOCKSINDIA";
name_line2 = "";         // put text here for a second line
name_size = label_size;
touch_label = false;   // true adds the word TOUCH above the finger slot
label_bold = 0.22;     // line width of the sunken lettering, as a share of letter height

$fn = 48;

// -------------------------------------------------------------- derived ---
z_bb = floor_t + under;      // board underside
z_bt = z_bb + board_t;       // board top
z_ceil = z_bt + head;        // underside of the lid plate
z_top = z_ceil + top_t;

ix0 = -fit;  ix1 = board_w + fit;  iy0 = -fit;  iy1 = board_l + fit;
ox0 = ix0 - wall;  ox1 = ix1 + wall;  oy0 = iy0 - wall;  oy1 = iy1 + wall;

snap_y0 = 22;  snap_y1 = 34;
z_snap = z_ceil - 1.4;

// -------------------------------------------------------------- helpers ---
module box(x0, y0, z0, x1, y1, z1)
    translate([x0, y0, z0]) cube([x1 - x0, y1 - y0, z1 - z0]);

module rect(x0, y0, x1, y1) translate([x0, y0]) square([x1 - x0, y1 - y0]);

module outline()
    translate([ox0 + corner_r, oy0 + corner_r])
        offset(corner_r) square([ox1 - ox0 - 2 * corner_r, oy1 - oy0 - 2 * corner_r]);

module mirror_x() { children(); translate([board_w, 0, 0]) mirror([1, 0, 0]) children(); }

// turn a lid-like part upside down so its top face lies on the print bed
module flip(ztop) translate([0, board_l, ztop]) rotate([180, 0, 0]) children();

// slot in the end wall for the metal USB shell (open at the top)
module usb_shell_slot(zbt, ztop)
    box(usb_x - usb_shell_w / 2 - usb_margin, board_l - 1, zbt - 0.3,
        usb_x + usb_shell_w / 2 + usb_margin, oy1 + 1, ztop + 1);

// wider pocket in the outer part of the wall for the plug's plastic body
module usb_plug_pocket(zbt, ztop)
    box(usb_x - usb_plug_w / 2, board_l + usb_overhang - 0.1, zbt + 1.63 - usb_plug_h / 2,
        usb_x + usb_plug_w / 2, oy1 + 1, ztop + 1);

// V-shaped finger window over PB1, open to the side of the case
module finger_cut(zbt, ztop) {
    zb = zbt - touch_drop;
    zt = ztop + 0.5;
    f = touch_flare * (zt - zb);
    translate([board_w - touch_depth, pb1_y, 0]) rotate([90, 0, 90])
        linear_extrude(touch_depth + fit + wall + 1)
            polygon([[-touch_w / 2, zb], [touch_w / 2, zb],
                     [touch_w / 2 + f, zt], [-touch_w / 2 - f, zt]]);
}

// latch ridge / groove running along y on the left wall face: a gentle slope
// underneath so the lid pushes on, a steep face on top so it does not lift off
module snap_tri(x, z, s, y0, y1)
    translate([x, y0, z]) rotate([-90, 0, 0])
        linear_extrude(y1 - y0) polygon([[0.01, -s * snap_hook], [-s, 0], [0.01, s]]);

// open tray that the board drops into
module tray(fl, zbb, ztop, bevel = 0) {
    zbt = zbb + board_t;
    difference() {
        hull() {
            linear_extrude(0.01) offset(delta = -bevel) outline();
            translate([0, 0, bevel]) linear_extrude(ztop - bevel) outline();
        }
        box(ix0, iy0, zbb, ix1, iy1, ztop + 1);                       // board pocket
        box(ledge_w, iy0, fl, board_w - ledge_w, iy1, zbb + 0.01);    // space under the board
        usb_shell_slot(zbt, ztop);
        usb_plug_pocket(zbt, ztop);
    }
}

// ----------------------------------------------------------------- base ---
// keyring loop: lies flat on the print bed, on the left corner of the RESET end
module key_loop() {
    r = loop_hole / 2 + loop_rim;
    cx = ox0 + corner_r + r;
    cy = oy0 - loop_hole / 2 - 0.8;
    linear_extrude(loop_t) difference() {
        hull() {
            translate([cx, cy]) circle(r = r);
            rect(cx - r, oy0 + 0.2, cx + r, oy0 + 1.0);
        }
        translate([cx, cy]) circle(d = loop_hole);
    }
}

// name on the underside, mirrored so it reads correctly from below
module name_cut()
    translate([board_w / 2, board_l / 2, -0.1]) linear_extrude(label_depth + 0.1)
        mirror([1, 0, 0]) rotate(90) {
            if (len(name_line2) == 0) stroke_text(name_line1, name_size);
            else {
                translate([0, name_size * 0.7]) stroke_text(name_line1, name_size);
                translate([0, -name_size * 0.7]) stroke_text(name_line2, name_size);
            }
        }

module base() {
    difference() {
        union() {
            tray(floor_t, z_bb, z_ceil, edge_bevel);
            if (loop_on) key_loop();
        }
        if (name_on) name_cut();
        finger_cut(z_bt, z_top);
        if (snap_h > 0) mirror_x()
            snap_tri(ix0, z_snap - snap_drop, snap_h + 0.05, snap_y0 - 0.5, snap_y1 + 0.5);
        // fingernail slot under the lid edge at the RESET end
        box(board_w / 2 - 4, oy0 - 1, z_ceil - 1.0, board_w / 2 + 4, oy0 + 1.0, z_ceil + 1);
    }
}

// ------------------------------------------------------------------ lid ---
function tab_tip_y(c, dir) = c[1] + dir * tab_tip;
function tab_hinge_y(c, dir) = c[1] + dir * (tab_tip - tab_len);

module yrect(cx, w, ya, yb) rect(cx - w / 2, min(ya, yb), cx + w / 2, max(ya, yb));

// 2D footprint of a button finger plus the slot around it
module tab_outer(c, dir)
    yrect(c[0], tab_w + 2 * slot_w, tab_hinge_y(c, dir), tab_tip_y(c, dir) + dir * slot_w);

module tab_cuts(c, dir) {
    yh = tab_hinge_y(c, dir);
    yt = tab_tip_y(c, dir);
    // U-shaped slot that frees the finger on three sides
    translate([0, 0, z_ceil - 1]) linear_extrude(top_t + 2) difference() {
        tab_outer(c, dir);
        yrect(c[0], tab_w, yh - dir, yt);
    }
    // thin strip that acts as the hinge
    translate([0, 0, z_ceil - 1]) linear_extrude(1 + top_t - hinge_t)
        yrect(c[0], tab_w + 2 * slot_w, yh, yh + dir * hinge_len);
    // bevel around the finger so a fingertip can push it below the surface
    intersection() {
        difference() {
            hull() {
                translate([0, 0, z_top]) linear_extrude(0.01) offset(delta = dish) tab_outer(c, dir);
                translate([0, 0, z_top - dish]) linear_extrude(0.01) tab_outer(c, dir);
            }
            translate([0, 0, z_top - dish - 1]) linear_extrude(dish + 2) tab_outer(c, dir);
        }
        translate([0, 0, z_top - dish - 1]) linear_extrude(dish + 2)
            yrect(c[0], tab_w + 10, yh + dir * (hinge_len + 1), yt + dir * 5);
    }
}

// Letters are drawn as simple strokes on a 4 x 6 grid, so the file needs no
// font and looks the same in every OpenSCAD build.
glyphs = [
    ["P", [[[0,0],[0,6],[3,6],[4,5],[4,4],[3,3],[0,3]]]],
    ["R", [[[0,0],[0,6],[3,6],[4,5],[4,4],[3,3],[0,3]], [[2,3],[4,0]]]],
    ["O", [[[1,0],[3,0],[4,1],[4,5],[3,6],[1,6],[0,5],[0,1],[1,0]]]],
    ["G", [[[4,5],[3,6],[1,6],[0,5],[0,1],[1,0],[3,0],[4,1],[4,3],[2,3]]]],
    ["T", [[[0,6],[4,6]], [[2,6],[2,0]]]],
    ["U", [[[0,6],[0,1],[1,0],[3,0],[4,1],[4,6]]]],
    ["C", [[[4,5],[3,6],[1,6],[0,5],[0,1],[1,0],[3,0],[4,1]]]],
    ["H", [[[0,0],[0,6]], [[4,0],[4,6]], [[0,3],[4,3]]]],
    ["E", [[[4,0],[0,0],[0,6],[4,6]], [[0,3],[3,3]]]],
    ["B", [[[0,0],[0,6],[3,6],[4,5],[4,4],[3,3],[0,3]], [[3,3],[4,2],[4,1],[3,0],[0,0]]]],
    ["L", [[[0,6],[0,0],[4,0]]]],
    ["K", [[[0,0],[0,6]], [[4,6],[0,2.5]], [[1.5,3.6],[4,0]]]],
    ["I", [[[2,0],[2,6]], [[1,0],[3,0]], [[1,6],[3,6]]]],
    ["N", [[[0,0],[0,6],[4,0],[4,6]]]],
    ["D", [[[0,0],[0,6],[2.5,6],[4,4.5],[4,1.5],[2.5,0],[0,0]]]],
    ["A", [[[0,0],[0,4],[2,6],[4,4],[4,0]], [[0,2.5],[4,2.5]]]],
    ["S", [[[4,5],[3,6],[1,6],[0,5],[0,4],[1,3],[3,3],[4,2],[4,1],[3,0],[1,0],[0,1]]]],
];
function glyph(ch) = glyphs[search([ch], glyphs)[0]][1];

module stroke_text(txt, size) {
    u = size / 6;
    adv = 5.8 * u;
    n = len(txt);
    translate([-((n - 1) * adv + 4 * u) / 2, -size / 2])
        for (i = [0:n - 1]) translate([i * adv, 0])
            for (path = glyph(txt[i])) for (j = [0:len(path) - 2]) hull() {
                translate(path[j] * u) circle(d = label_bold * size, $fn = 16);
                translate(path[j + 1] * u) circle(d = label_bold * size, $fn = 16);
            }
}

module label(txt, x, y, size, angle = 0)
    translate([x, y, z_top - label_depth]) linear_extrude(label_depth + 0.1)
        rotate(angle) stroke_text(txt, size);

module lid() {
    block_hw = touch_w / 2 + touch_flare * (z_top + 0.5 - z_bt + touch_drop) + 1.2;
    difference() {
        union() {
            translate([0, 0, z_ceil]) hull() {
                linear_extrude(top_t - edge_bevel) outline();
                translate([0, 0, top_t - 0.01]) linear_extrude(0.01) offset(delta = -edge_bevel) outline();
            }
            // lips: sit inside the walls and hold the board's long edges down
            mirror_x() box(ix0 + lip_fit, iy0 + lip_fit, z_bt + hold_gap,
                           ix0 + lip_fit + lip_t, iy1 - lip_fit, z_ceil + 0.01);
            if (snap_h > 0) mirror_x() snap_tri(ix0 + lip_fit, z_snap, snap_h, snap_y0, snap_y1);
            // solid block that the touch window is carved out of
            box(board_w - touch_depth - 1.2, pb1_y - block_hw, z_bt + hold_gap,
                ix1 - lip_fit, pb1_y + block_hw, z_ceil + 0.01);
            // pins under the button fingers
            for (c = [prog_xy, reset_xy]) translate([c[0], c[1], z_bt + sw_h + nub_gap])
                cylinder(d = nub_d, h = z_ceil + 0.01 - (z_bt + sw_h + nub_gap));
        }
        tab_cuts(prog_xy, 1);
        tab_cuts(reset_xy, -1);
        finger_cut(z_bt, z_top);
        usb_plug_pocket(z_bt, z_top);
        label("PROG", prog_xy[0], 37.0, label_size);     // centred above the PROG button
        if (touch_label) label("TOUCH", 17.0, 24.0, 2.0);
        label("RESET", 2.2, 6.9, label_size, 90);        // along the RESET button
    }
}

// ------------------------------------------------------------- fit test ---
// A thin tray plus a thin cover with sighting holes.  Uses the same outline,
// clearances and positions as the real case, but prints in a few minutes.
ft_floor = 0.6;
ft_zbb = ft_floor + under;
ft_zbt = ft_zbb + board_t;
ft_ztop = ft_zbt + 1.9;
ft_plate = 0.8;

module fit_tray() {
    difference() {
        tray(ft_floor, ft_zbb, ft_ztop);
        // notch that should line up with the PB1 pad
        box(ix1 - 0.1, pb1_y - pad_w / 2 - 0.15, ft_zbt, ox1 + 1, pb1_y + pad_w / 2 + 0.15, ft_ztop + 1);
    }
}

module fit_cover() {
    difference() {
        union() {
            translate([0, 0, ft_ztop]) linear_extrude(ft_plate) outline();
            mirror_x() box(ix0 + lip_fit, iy0 + lip_fit, ft_ztop - 1.0,
                           ix0 + lip_fit + lip_t, iy1 - lip_fit, ft_ztop + 0.01);
        }
        translate([0, 0, ft_ztop - 2]) linear_extrude(ft_plate + 4) {
            for (c = [prog_xy, reset_xy]) translate(c) circle(d = 2.6);   // button tops
            for (h = holes) translate(h) circle(d = hole_d);              // mounting holes
            rect(board_w - pad_len - 0.15, pb1_y - pad_w / 2 - 0.15,      // PB1 pad
                 ox1 + 1, pb1_y + pad_w / 2 + 0.15);
            rect(usb_x - usb_shell_w / 2 - 0.3, board_l + usb_overhang - usb_shell_len - 0.3,
                 usb_x + usb_shell_w / 2 + 0.3, oy1 + 1);                 // USB shell
        }
    }
}

// ------------------------------------------------- stand-in for the board ---
module board_pcb() box(0, 0, z_bb, board_w, board_l, z_bt);

module board_metal() {
    box(usb_x - usb_shell_w / 2, board_l + usb_overhang - usb_shell_len, z_bt,
        usb_x + usb_shell_w / 2, board_l + usb_overhang, z_bt + usb_shell_h);
    for (c = [prog_xy, reset_xy]) {
        box(c[0] - sw_size / 2, c[1] - sw_size / 2, z_bt, c[0] + sw_size / 2, c[1] + sw_size / 2, z_bt + 1.2);
        translate([c[0], c[1], z_bt]) cylinder(d = 2, h = sw_h);
    }
    for (i = [0:15]) mirror_x()
        box(-0.01, 2.9 + i * 2.54 - pad_w / 2, z_bt, pad_len, 2.9 + i * 2.54 + pad_w / 2, z_bt + 0.05);
}

// ---------------------------------------------------------------- output ---
if (part == "base") base();
if (part == "lid") flip(z_top) lid();
if (part == "fit_test") {
    fit_tray();
    translate([ox1 - ox0 + 4, 0, 0]) flip(ft_ztop + ft_plate) fit_cover();
}
if (part == "asm_base" || part == "asm_all") base();
if (part == "asm_lid" || part == "asm_all") lid();
if (part == "asm_board" || part == "asm_all") board_pcb();
if (part == "asm_metal" || part == "asm_all") board_metal();
