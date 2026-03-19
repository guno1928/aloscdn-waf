#include "textflag.h"


TEXT ·callFilter(SB), NOSPLIT, $40-24
    MOVQ fn+0(FP), AX
    MOVQ arg+8(FP), CX
    CALL AX
    MOVQ AX, ret+16(FP)
	RET 
