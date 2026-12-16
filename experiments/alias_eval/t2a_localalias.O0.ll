; ModuleID = 'flow_compare/src/t2a_localalias.c'
source_filename = "flow_compare/src/t2a_localalias.c"
target datalayout = "e-m:e-p270:32:32-p271:32:32-p272:64:64-i64:64-i128:128-f80:128-n8:16:32:64-S128"
target triple = "x86_64-pc-linux-gnu"

%struct._TREQ = type { [3 x %struct._TSET], i64 }
%struct._TSET = type { i32, [64 x i64] }
%struct._WDF_IO_QUEUE_CONFIG = type { ptr }
%struct._UNICODE_STRING = type { i16, i16, ptr }

; Function Attrs: noinline nounwind optnone uwtable
define dso_local i32 @T2AProcess(ptr noundef %0, ptr noundef %1) #0 {
  %3 = alloca i32, align 4
  %4 = alloca ptr, align 8
  %5 = alloca ptr, align 8
  %6 = alloca ptr, align 8
  %7 = alloca i64, align 8
  %8 = alloca i32, align 4
  %9 = alloca i64, align 8
  %10 = alloca [64 x i64], align 16
  %11 = alloca ptr, align 8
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
  br label %51

18:                                               ; preds = %2
  %19 = load ptr, ptr %6, align 8
  store ptr %19, ptr %11, align 8
  %20 = load ptr, ptr %11, align 8
  %21 = getelementptr inbounds %struct._TREQ, ptr %20, i32 0, i32 0
  %22 = getelementptr inbounds [3 x %struct._TSET], ptr %21, i64 0, i64 0
  %23 = getelementptr inbounds %struct._TSET, ptr %22, i32 0, i32 0
  %24 = load i32, ptr %23, align 8
  %25 = icmp ugt i32 %24, 64
  br i1 %25, label %26, label %27

26:                                               ; preds = %18
  store i32 -1073741811, ptr %3, align 4
  br label %51

27:                                               ; preds = %18
  store i64 0, ptr %9, align 8
  br label %28

28:                                               ; preds = %47, %27
  %29 = load i64, ptr %9, align 8
  %30 = load ptr, ptr %11, align 8
  %31 = getelementptr inbounds %struct._TREQ, ptr %30, i32 0, i32 0
  %32 = getelementptr inbounds [3 x %struct._TSET], ptr %31, i64 0, i64 0
  %33 = getelementptr inbounds %struct._TSET, ptr %32, i32 0, i32 0
  %34 = load i32, ptr %33, align 8
  %35 = zext i32 %34 to i64
  %36 = icmp ult i64 %29, %35
  br i1 %36, label %37, label %50

37:                                               ; preds = %28
  %38 = load ptr, ptr %11, align 8
  %39 = getelementptr inbounds %struct._TREQ, ptr %38, i32 0, i32 0
  %40 = getelementptr inbounds [3 x %struct._TSET], ptr %39, i64 0, i64 0
  %41 = getelementptr inbounds %struct._TSET, ptr %40, i32 0, i32 1
  %42 = load i64, ptr %9, align 8
  %43 = getelementptr inbounds [64 x i64], ptr %41, i64 0, i64 %42
  %44 = load i64, ptr %43, align 8
  %45 = load i64, ptr %9, align 8
  %46 = getelementptr inbounds [64 x i64], ptr %10, i64 0, i64 %45
  store i64 %44, ptr %46, align 8
  br label %47

47:                                               ; preds = %37
  %48 = load i64, ptr %9, align 8
  %49 = add i64 %48, 1
  store i64 %49, ptr %9, align 8
  br label %28, !llvm.loop !6

50:                                               ; preds = %28
  store i32 0, ptr %3, align 4
  br label %51

51:                                               ; preds = %50, %26, %16
  %52 = load i32, ptr %3, align 4
  ret i32 %52
}

declare i32 @WdfRequestRetrieveInputBuffer(ptr noundef, i64 noundef, ptr noundef, ptr noundef) #1

; Function Attrs: noinline nounwind optnone uwtable
define dso_local void @T2AHandler(ptr noundef %0, ptr noundef %1, i64 noundef %2, i64 noundef %3, i64 noundef %4) #0 {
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
  %16 = call i32 @T2AProcess(ptr noundef %15, ptr noundef %12)
  store i32 %16, ptr %11, align 4
  br label %18

17:                                               ; preds = %5
  store i32 -1073741811, ptr %11, align 4
  br label %18

18:                                               ; preds = %17, %14
  ret void
}

; Function Attrs: noinline nounwind optnone uwtable
define dso_local i32 @T2AInit(ptr noundef %0, ptr noundef %1) #0 {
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
  store ptr @T2AHandler, ptr %13, align 8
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
