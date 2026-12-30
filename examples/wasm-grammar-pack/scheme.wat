;; Pure-compute `gap_wasm_grammar_v1` dynamic AST scanner for Scheme / Racket (`.scm`, `.rkt`).
;; Zero host/WASI imports. Exports: `memory`, `gap_alloc(i32)->i32`, `gap_extract(i32,i32)->i64`.
;; Dynamically scans JSON `"source":"..."` for `(define (<ident>` functions, `(define <ident>` constants, and `(require <mod>` imports.
(module
  (memory (export "memory") 4 64)
  (global $in_base i32 (i32.const 4096))

  ;; Static JSON fragments (0..512)
  (data (i32.const 0)   "\"source\":\"")                                                     ;; len 10
  (data (i32.const 16)  "{\"rel_path\":\"\",\"language\":\"scheme\",\"grammar_version\":\"wasm-1.0\",\"nodes\":[") ;; len 73
  (data (i32.const 112) "{\"local_key\":\"sym:scheme:")                                       ;; len 25
  (data (i32.const 144) "\",\"node_type\":\"Symbol\",\"label\":\"")                           ;; len 32
  (data (i32.const 192) "\",\"symbol_kind\":\"function\",\"start_line\":")                    ;; len 40
  (data (i32.const 240) "\",\"symbol_kind\":\"const\",\"start_line\":")                       ;; len 37
  (data (i32.const 288) ",\"end_line\":")                                                     ;; len 12
  (data (i32.const 304) ",\"start_byte\":0,\"end_byte\":0,\"signature\":\"(define ")          ;; len 50
  (data (i32.const 368) "\"}")                                                                ;; len 2
  (data (i32.const 384) "],\"refs\":[")                                                       ;; len 10
  (data (i32.const 400) "{\"edge_type\":\"IMPORTS\",\"target\":\"")                           ;; len 33
  (data (i32.const 448) "]}")                                                                 ;; len 2
  (data (i32.const 464) "(define (")                                                          ;; len 9
  (data (i32.const 480) "(define ")                                                           ;; len 8
  (data (i32.const 496) "(require ")                                                          ;; len 9

  (func $ensure_cap (param $needed i32)
    (local $cur_bytes i32)
    (local $add_pages i32)
    (local.set $cur_bytes (i32.shl (memory.size) (i32.const 16)))
    (if (i32.gt_u (local.get $needed) (local.get $cur_bytes))
      (then
        (local.set $add_pages
          (i32.shr_u
            (i32.add (i32.sub (local.get $needed) (local.get $cur_bytes)) (i32.const 65535))
            (i32.const 16)))
        (drop (memory.grow (local.get $add_pages)))))
  )

  (func (export "gap_alloc") (param $len i32) (result i32)
    (call $ensure_cap (i32.add (global.get $in_base) (i32.add (local.get $len) (i32.const 16384))))
    (global.get $in_base)
  )

  (func $copy (param $dst i32) (param $src i32) (param $len i32) (result i32)
    (local $i i32)
    (block $done
      (loop $loop
        (br_if $done (i32.ge_u (local.get $i) (local.get $len)))
        (i32.store8
          (i32.add (local.get $dst) (local.get $i))
          (i32.load8_u (i32.add (local.get $src) (local.get $i))))
        (local.set $i (i32.add (local.get $i) (i32.const 1)))
        (br $loop)))
    (i32.add (local.get $dst) (local.get $len))
  )

  (func $write_u32 (param $dst i32) (param $val i32) (result i32)
    (local $tmp i32)
    (local $n i32)
    (local $p i32)
    (local.set $tmp (i32.const 960))
    (if (i32.eqz (local.get $val))
      (then
        (i32.store8 (local.get $dst) (i32.const 48))
        (return (i32.add (local.get $dst) (i32.const 1)))))
    (block $done
      (loop $digits
        (br_if $done (i32.eqz (local.get $val)))
        (i32.store8
          (i32.add (local.get $tmp) (local.get $n))
          (i32.add (i32.const 48) (i32.rem_u (local.get $val) (i32.const 10))))
        (local.set $val (i32.div_u (local.get $val) (i32.const 10)))
        (local.set $n (i32.add (local.get $n) (i32.const 1)))
        (br $digits)))
    (local.set $p (local.get $dst))
    (block $out
      (loop $rev
        (br_if $out (i32.eqz (local.get $n)))
        (local.set $n (i32.sub (local.get $n) (i32.const 1)))
        (i32.store8 (local.get $p) (i32.load8_u (i32.add (local.get $tmp) (local.get $n))))
        (local.set $p (i32.add (local.get $p) (i32.const 1)))
        (br $rev)))
    (local.get $p)
  )

  (func $match_at (param $a i32) (param $a_end i32) (param $b i32) (param $len i32) (result i32)
    (local $i i32)
    (if (i32.gt_u (i32.add (local.get $a) (local.get $len)) (local.get $a_end))
      (then (return (i32.const 0))))
    (block $ok
      (loop $cmp
        (br_if $ok (i32.ge_u (local.get $i) (local.get $len)))
        (if (i32.ne
              (i32.load8_u (i32.add (local.get $a) (local.get $i)))
              (i32.load8_u (i32.add (local.get $b) (local.get $i))))
          (then (return (i32.const 0))))
        (local.set $i (i32.add (local.get $i) (i32.const 1)))
        (br $cmp)))
    (i32.const 1)
  )

  ;; True if `c` is safe Scheme identifier/module char `[A-Za-z0-9_/?!.-]`.
  (func $is_sym (param $c i32) (result i32)
    (if (i32.and (i32.ge_u (local.get $c) (i32.const 97)) (i32.le_u (local.get $c) (i32.const 122))) (then (return (i32.const 1))))
    (if (i32.and (i32.ge_u (local.get $c) (i32.const 65)) (i32.le_u (local.get $c) (i32.const 90)))  (then (return (i32.const 1))))
    (if (i32.and (i32.ge_u (local.get $c) (i32.const 48)) (i32.le_u (local.get $c) (i32.const 57)))  (then (return (i32.const 1))))
    (if (i32.eq (local.get $c) (i32.const 95)) (then (return (i32.const 1)))) ;; _
    (if (i32.eq (local.get $c) (i32.const 45)) (then (return (i32.const 1)))) ;; -
    (if (i32.eq (local.get $c) (i32.const 47)) (then (return (i32.const 1)))) ;; /
    (if (i32.eq (local.get $c) (i32.const 46)) (then (return (i32.const 1)))) ;; .
    (if (i32.eq (local.get $c) (i32.const 63)) (then (return (i32.const 1)))) ;; ?
    (i32.eq (local.get $c) (i32.const 33))                                     ;; !
  )

  (func $emit_node
    (param $nodes_p i32) (param $nodes_cnt i32) (param $line i32)
    (param $id_buf i32) (param $id_len i32) (param $is_fn i32)
    (result i32)
    (if (i32.gt_u (local.get $nodes_cnt) (i32.const 0))
      (then
        (i32.store8 (local.get $nodes_p) (i32.const 44))
        (local.set $nodes_p (i32.add (local.get $nodes_p) (i32.const 1)))))
    (local.set $nodes_p (call $copy (local.get $nodes_p) (i32.const 112) (i32.const 25)))
    (local.set $nodes_p (call $write_u32 (local.get $nodes_p) (local.get $line)))
    (i32.store8 (local.get $nodes_p) (i32.const 58))
    (local.set $nodes_p (i32.add (local.get $nodes_p) (i32.const 1)))
    (local.set $nodes_p (call $copy (local.get $nodes_p) (local.get $id_buf) (local.get $id_len)))
    (local.set $nodes_p (call $copy (local.get $nodes_p) (i32.const 144) (i32.const 32)))
    (local.set $nodes_p (call $copy (local.get $nodes_p) (local.get $id_buf) (local.get $id_len)))
    (if (local.get $is_fn)
      (then (local.set $nodes_p (call $copy (local.get $nodes_p) (i32.const 192) (i32.const 40))))
      (else (local.set $nodes_p (call $copy (local.get $nodes_p) (i32.const 240) (i32.const 37)))))
    (local.set $nodes_p (call $write_u32 (local.get $nodes_p) (local.get $line)))
    (local.set $nodes_p (call $copy (local.get $nodes_p) (i32.const 288) (i32.const 12)))
    (local.set $nodes_p (call $write_u32 (local.get $nodes_p) (local.get $line)))
    (local.set $nodes_p (call $copy (local.get $nodes_p) (i32.const 304) (i32.const 50)))
    (local.set $nodes_p (call $copy (local.get $nodes_p) (local.get $id_buf) (local.get $id_len)))
    (local.set $nodes_p (call $copy (local.get $nodes_p) (i32.const 368) (i32.const 2)))
    (local.get $nodes_p)
  )

  (func (export "gap_extract") (param $in_ptr i32) (param $in_len i32) (result i64)
    (local $end i32)
    (local $p i32)
    (local $found i32)
    (local $line i32)
    (local $at_start i32)
    (local $nodes_base i32)
    (local $nodes_p i32)
    (local $nodes_cnt i32)
    (local $refs_base i32)
    (local $refs_p i32)
    (local $refs_cnt i32)
    (local $id_buf i32)
    (local $id_len i32)
    (local $ch i32)
    (local $is_fn i32)
    (local $final_base i32)
    (local $final_p i32)
    (local $refs_len i32)
    (local $nodes_len i32)

    (local.set $end (i32.add (local.get $in_ptr) (local.get $in_len)))
    (local.set $id_buf (i32.const 1024))
    (local.set $nodes_base (i32.and (i32.add (local.get $end) (i32.const 63)) (i32.const -64)))
    (local.set $refs_base  (i32.add (local.get $nodes_base) (i32.const 131072)))
    (local.set $final_base (i32.add (local.get $refs_base) (i32.const 65536)))
    (call $ensure_cap (i32.add (local.get $final_base) (i32.const 204800)))

    (local.set $nodes_p (local.get $nodes_base))
    (local.set $refs_p  (local.get $refs_base))
    (local.set $line (i32.const 1))
    (local.set $at_start (i32.const 1))

    (local.set $p (local.get $in_ptr))
    (block $found_src
      (loop $scan_src
        (br_if $found_src (i32.ge_u (local.get $p) (local.get $end)))
        (if (call $match_at (local.get $p) (local.get $end) (i32.const 0) (i32.const 10))
          (then
            (local.set $p (i32.add (local.get $p) (i32.const 10)))
            (local.set $found (i32.const 1))
            (br $found_src)))
        (local.set $p (i32.add (local.get $p) (i32.const 1)))
        (br $scan_src)))

    (if (local.get $found)
      (then
        (block $done_src
          (loop $walk
            (br_if $done_src (i32.ge_u (local.get $p) (local.get $end)))
            (local.set $ch (i32.load8_u (local.get $p)))
            (br_if $done_src (i32.eq (local.get $ch) (i32.const 34)))

            (if (i32.eq (local.get $ch) (i32.const 92))
              (then
                (if (i32.lt_u (i32.add (local.get $p) (i32.const 1)) (local.get $end))
                  (then
                    (local.set $ch (i32.load8_u (i32.add (local.get $p) (i32.const 1))))
                    (if (i32.eq (local.get $ch) (i32.const 110))
                      (then
                        (local.set $line (i32.add (local.get $line) (i32.const 1)))
                        (local.set $at_start (i32.const 1)))
                      (else
                        (if (i32.ne (local.get $ch) (i32.const 116))
                          (then (local.set $at_start (i32.const 0))))))
                    (local.set $p (i32.add (local.get $p) (i32.const 2))))
                  (else
                    (local.set $p (i32.add (local.get $p) (i32.const 1)))))
                (br $walk)))

            (if (local.get $at_start)
              (then
                (if (i32.eq (local.get $ch) (i32.const 32))
                  (then
                    (local.set $p (i32.add (local.get $p) (i32.const 1)))
                    (br $walk)))

                ;; Match `(define (` or `(define `
                (local.set $is_fn (i32.const -1))
                (if (call $match_at (local.get $p) (local.get $end) (i32.const 464) (i32.const 9))
                  (then
                    (local.set $p (i32.add (local.get $p) (i32.const 9)))
                    (local.set $is_fn (i32.const 1)))
                  (else
                    (if (call $match_at (local.get $p) (local.get $end) (i32.const 480) (i32.const 8))
                      (then
                        (local.set $p (i32.add (local.get $p) (i32.const 8)))
                        (local.set $is_fn (i32.const 0))))))

                (if (i32.ge_s (local.get $is_fn) (i32.const 0))
                  (then
                    (local.set $id_len (i32.const 0))
                    (block $end_id
                      (loop $read_id
                        (br_if $end_id (i32.ge_u (local.get $p) (local.get $end)))
                        (br_if $end_id (i32.ge_u (local.get $id_len) (i32.const 96)))
                        (local.set $ch (i32.load8_u (local.get $p)))
                        (br_if $end_id (i32.eqz (call $is_sym (local.get $ch))))
                        (i32.store8 (i32.add (local.get $id_buf) (local.get $id_len)) (local.get $ch))
                        (local.set $id_len (i32.add (local.get $id_len) (i32.const 1)))
                        (local.set $p (i32.add (local.get $p) (i32.const 1)))
                        (br $read_id)))
                    (if (i32.and (i32.gt_u (local.get $id_len) (i32.const 0)) (i32.lt_u (local.get $nodes_cnt) (i32.const 400)))
                      (then
                        (local.set $nodes_p
                          (call $emit_node
                            (local.get $nodes_p) (local.get $nodes_cnt) (local.get $line)
                            (local.get $id_buf) (local.get $id_len) (local.get $is_fn)))
                        (local.set $nodes_cnt (i32.add (local.get $nodes_cnt) (i32.const 1)))))
                    (local.set $at_start (i32.const 0))
                    (br $walk)))

                ;; Match `(require `
                (if (call $match_at (local.get $p) (local.get $end) (i32.const 496) (i32.const 9))
                  (then
                    (local.set $p (i32.add (local.get $p) (i32.const 9)))
                    ;; Skip optional `\"` or `(` prefix
                    (if (i32.and
                          (i32.lt_u (i32.add (local.get $p) (i32.const 1)) (local.get $end))
                          (i32.and
                            (i32.eq (i32.load8_u (local.get $p)) (i32.const 92))
                            (i32.eq (i32.load8_u (i32.add (local.get $p) (i32.const 1))) (i32.const 34))))
                      (then (local.set $p (i32.add (local.get $p) (i32.const 2)))))
                    (if (i32.and
                          (i32.lt_u (local.get $p) (local.get $end))
                          (i32.eq (i32.load8_u (local.get $p)) (i32.const 40)))
                      (then (local.set $p (i32.add (local.get $p) (i32.const 1)))))
                    (local.set $id_len (i32.const 0))
                    (block $end_req
                      (loop $read_req
                        (br_if $end_req (i32.ge_u (local.get $p) (local.get $end)))
                        (br_if $end_req (i32.ge_u (local.get $id_len) (i32.const 96)))
                        (local.set $ch (i32.load8_u (local.get $p)))
                        (br_if $end_req (i32.eqz (call $is_sym (local.get $ch))))
                        (i32.store8 (i32.add (local.get $id_buf) (local.get $id_len)) (local.get $ch))
                        (local.set $id_len (i32.add (local.get $id_len) (i32.const 1)))
                        (local.set $p (i32.add (local.get $p) (i32.const 1)))
                        (br $read_req)))
                    (if (i32.and (i32.gt_u (local.get $id_len) (i32.const 0)) (i32.lt_u (local.get $refs_cnt) (i32.const 400)))
                      (then
                        (if (i32.gt_u (local.get $refs_cnt) (i32.const 0))
                          (then
                            (i32.store8 (local.get $refs_p) (i32.const 44))
                            (local.set $refs_p (i32.add (local.get $refs_p) (i32.const 1)))))
                        (local.set $refs_p (call $copy (local.get $refs_p) (i32.const 400) (i32.const 33)))
                        (local.set $refs_p (call $copy (local.get $refs_p) (local.get $id_buf) (local.get $id_len)))
                        (local.set $refs_p (call $copy (local.get $refs_p) (i32.const 368) (i32.const 2)))
                        (local.set $refs_cnt (i32.add (local.get $refs_cnt) (i32.const 1)))))
                    (local.set $at_start (i32.const 0))
                    (br $walk)))

                (local.set $at_start (i32.const 0))))

            (local.set $p (i32.add (local.get $p) (i32.const 1)))
            (br $walk)))))

    (local.set $nodes_len (i32.sub (local.get $nodes_p) (local.get $nodes_base)))
    (local.set $refs_len  (i32.sub (local.get $refs_p)  (local.get $refs_base)))
    (local.set $final_p (call $copy (local.get $final_base) (i32.const 16) (i32.const 73)))
    (local.set $final_p (call $copy (local.get $final_p) (local.get $nodes_base) (local.get $nodes_len)))
    (local.set $final_p (call $copy (local.get $final_p) (i32.const 384) (i32.const 10)))
    (local.set $final_p (call $copy (local.get $final_p) (local.get $refs_base) (local.get $refs_len)))
    (local.set $final_p (call $copy (local.get $final_p) (i32.const 448) (i32.const 2)))

    (i64.or
      (i64.shl (i64.extend_i32_u (local.get $final_base)) (i64.const 32))
      (i64.extend_i32_u (i32.sub (local.get $final_p) (local.get $final_base))))
  )
)
