; ModuleID = 'flow_compare/src/t2b_structfield.c'
source_filename = "flow_compare/src/t2b_structfield.c"
target datalayout = "e-m:e-p270:32:32-p271:32:32-p272:64:64-i64:64-i128:128-f80:128-n8:16:32:64-S128"
target triple = "x86_64-pc-linux-gnu"

%struct._TCTX = type { ptr, i64 }
%struct._TREQ = type { [3 x %struct._TSET], i64 }
%struct._TSET = type { i32, [64 x i64] }
%struct._WDF_IO_QUEUE_CONFIG = type { ptr }
%struct._UNICODE_STRING = type { i16, i16, ptr }

; Function Attrs: noinline nounwind optnone uwtable
define dso_local i32 @T2BProcess(ptr noundef %0, ptr noundef %1) #0 {
  %3 = alloca i32, align 4
  %4 = alloca ptr, align 8
  %5 = alloca ptr, align 8
  %6 = alloca ptr, align 8
  %7 = alloca i64, align 8
  %8 = alloca i32, align 4
  %9 = alloca i64, align 8
  %10 = alloca [64 x i64], align 16
  %11 = alloca %struct._TCTX, align 8
  store ptr %0, ptr %4, align 8
  store ptr %1, ptr %5, align 8
  %12 = load ptr, ptr %4, align 8
  %13 = call i32 @WdfRequestRetrieveInputBuffer(ptr noundef %12, i64 noundef 1568, ptr noundef %6, ptr noundef %7)
  store i32 %13, ptr %8, align 4
  %14 = load i32, ptr %8, align 4
  %15 = icmp sge i32 %14, 0
  br i1 %15, label %18, label %16

16:                                               ; preds = %2
  %17 = load i32, ptr %8, align 4
  store i32 %17, ptr %3, align 4
  br label %56

18:                                               ; preds = %2
  %19 = load ptr, ptr %6, align 8
  %20 = getelementptr inbounds %struct._TCTX, ptr %11, i32 0, i32 0
  store ptr %19, ptr %20, align 8
  %21 = getelementptr inbounds %struct._TCTX, ptr %11, i32 0, i32 1
  store i64 1, ptr %21, align 8
  %22 = getelementptr inbounds %struct._TCTX, ptr %11, i32 0, i32 0
  %23 = load ptr, ptr %22, align 8
  %24 = getelementptr inbounds %struct._TREQ, ptr %23, i32 0, i32 0
  %25 = getelementptr inbounds [3 x %struct._TSET], ptr %24, i64 0, i64 0
  %26 = getelementptr inbounds %struct._TSET, ptr %25, i32 0, i32 0
  %27 = load i32, ptr %26, align 8
  %28 = icmp ugt i32 %27, 64
  br i1 %28, label %29, label %30

29:                                               ; preds = %18
  store i32 -1073741811, ptr %3, align 4
  br label %56

30:                                               ; preds = %18
  store i64 0, ptr %9, align 8
  br label %31

31:                                               ; preds = %52, %30
  %32 = load i64, ptr %9, align 8
  %33 = getelementptr inbounds %struct._TCTX, ptr %11, i32 0, i32 0
  %34 = load ptr, ptr %33, align 8
  %35 = getelementptr inbounds %struct._TREQ, ptr %34, i32 0, i32 0
  %36 = getelementptr inbounds [3 x %struct._TSET], ptr %35, i64 0, i64 0
  %37 = getelementptr inbounds %struct._TSET, ptr %36, i32 0, i32 0
  %38 = load i32, ptr %37, align 8
  %39 = zext i32 %38 to i64
  %40 = icmp ult i64 %32, %39
  br i1 %40, label %41, label %55

41:                                               ; preds = %31
  %42 = getelementptr inbounds %struct._TCTX, ptr %11, i32 0, i32 0
  %43 = load ptr, ptr %42, align 8
  %44 = getelementptr inbounds %struct._TREQ, ptr %43, i32 0, i32 0
  %45 = getelementptr inbounds [3 x %struct._TSET], ptr %44, i64 0, i64 0
  %46 = getelementptr inbounds %struct._TSET, ptr %45, i32 0, i32 1
  %47 = load i64, ptr %9, align 8
  %48 = getelementptr inbounds [64 x i64], ptr %46, i64 0, i64 %47
  %49 = load i64, ptr %48, align 8
  %50 = load i64, ptr %9, align 8
  %51 = getelementptr inbounds [64 x i64], ptr %10, i64 0, i64 %50
  store i64 %49, ptr %51, align 8
  br label %52

52:                                               ; preds = %41
  %53 = load i64, ptr %9, align 8
  %54 = add i64 %53, 1
  store i64 %54, ptr %9, align 8
  br label %31, !llvm.loop !6

55:                                               ; preds = %31
  store i32 0, ptr %3, align 4
  br label %56

56:                                               ; preds = %55, %29, %16
  %57 = load i32, ptr %3, align 4
  ret i32 %57
}

declare i32 @WdfRequestRetrieveInputBuffer(ptr noundef, i64 noundef, ptr noundef, ptr noundef) #1

; Function Attrs: noinline nounwind optnone uwtable
define dso_local void @T2BHandler(ptr noundef %0, ptr noundef %1, i64 noundef %2, i64 noundef %3, i64 noundef %4) #0 {
  %6 = alloca ptr, align 8
  %7 = alloca ptr, align 8
  %8 = alloca i64, align 8
  %9 = alloca i64, align 8
  %10 = alloca i64, align 8
  %11 = alloca i32, align 4
  %12 = alloca i64, align 8
  store ptr %0, ptr %6, align 8
  store ptr %1, ptr %7, align 8
  store i64 %2, ptr %8, align 8
  store i64 %3, ptr %9, align 8
  store i64 %4, ptr %10, align 8
  store i64 0, ptr %12, align 8
  %13 = load i64, ptr %10, align 8
  switch i64 %13, label %17 [
    i64 2237440, label %14
  ]

14:                                               ; preds = %5
  %15 = load ptr, ptr %7, align 8
  %16 = call i32 @T2BProcess(ptr noundef %15, ptr noundef %12)
  store i32 %16, ptr %11, align 4
  br label %18

17:                                               ; preds = %5
  store i32 -1073741811, ptr %11, align 4
  br label %18

18:                                               ; preds = %17, %14
  ret void
}

; Function Attrs: noinline nounwind optnone uwtable
define dso_local i32 @T2BInit(ptr noundef %0, ptr noundef %1) #0 {
  %3 = alloca ptr, align 8
  %4 = alloca ptr, align 8
  %5 = alloca %struct._WDF_IO_QUEUE_CONFIG, align 8
  %6 = alloca i32, align 4
  %7 = alloca %struct._UNICODE_STRING, align 8
  %8 = alloca %struct._UNICODE_STRING, align 8
  store ptr %0, ptr %3, align 8
  store ptr %1, ptr %4, align 8
  %9 = load ptr, ptr %3, align 8
  %10 = call i32 @WdfDeviceInitAssignName(ptr noundef %9, ptr noundef %7)
  store i32 %10, ptr %6, align 4
  %11 = load ptr, ptr %4, align 8
  %12 = call i32 @WdfDeviceCreateSymbolicLink(ptr noundef %11, ptr noundef %8)
  store i32 %12, ptr %6, align 4
  %13 = getelementptr inbounds %struct._WDF_IO_QUEUE_CONFIG, ptr %5, i32 0, i32 0
  store ptr @T2BHandler, ptr %13, align 8
  %14 = load i32, ptr %6, align 4
  ret i32 %14
}

declare i32 @WdfDeviceInitAssignName(ptr noundef, ptr noundef) #1

declare i32 @WdfDeviceCreateSymbolicLink(ptr noundef, ptr noundef) #1

attributes #0 = { noinline nounwind optnone uwtable "frame-pointer"="all" "min-legal-vector-width"="0" "no-trapping-math"="true" "stack-protector-buffer-size"="8" "target-cpu"="x86-64" "target-features"="+cmov,+cx8,+fxsr,+mmx,+sse,+sse2,+x87" "tune-cpu"="generic" }
attributes #1 = { "frame-pointer"="all" "no-trapping-math"="true" "stack-protector-buffer-size"="8" "target-cpu"="x86-64" "target-features"="+cmov,+cx8,+fxsr,+mmx,+sse,+sse2,+x87" "tune-cpu"="generic" }

!llvm.module.flags = !{!0, !1, !2, !3, !4}
!llvm.ident = !{!5}

!0 = !{i32 1, !"wchar_size", i32 4}
!1 = !{i32 8, !"PIC Level", i32 2}
!2 = !{i32 7, !"PIE Level", i32 2}
!3 = !{i32 7, !"uwtable", i32 2}
!4 = !{i32 7, !"frame-pointer", i32 2}
!5 = !{!"Ubuntu clang version 18.1.3 (1ubuntu1)"}
!6 = distinct !{!6, !7}
!7 = !{!"llvm.loop.mustprogress"}
