const mongoose = require('mongoose');

let visitorSchema=mongoose.Schema({

    userId:{
        type:mongoose.Schema.Types.ObjectId,
        ref:"users",
        required:[true,"userid is required"]
    },

    adminId:{
        type:mongoose.Schema.Types.ObjectId,
        ref:"users",
        required:[true,"adminId is required"]
    },

    flatId:{
        type:mongoose.Schema.Types.ObjectId,
        ref:"flats",
        required:[true,"flatId is required"]
    },

    visitorName:{
        type:String,
        required:[true,"Visitor name is mandatory"],
        minlength:[3,"Give atleast 3 characters"]
    },

    phone:{
        type:String,
        required:[true,"Phone number is mandatory"]
    },

    purpose:{
        type:String,
        required:[true,"Purpose is mandatory"],
        enum:["Personal","Delivery","Maintenance","Guest","Other"]
    },

    date:{
        type:String,
        default:()=>new Date().toLocaleDateString()
    },

    status:{
        type:String,
        enum:["Pending","Approved","Rejected","Checked In","Checked Out"],
        default:"Pending"
    },

    entryTime:{
        type:Date,
        default:null
    },

    exitTime:{
        type:Date,
        default:null
    }

},{timestamps:true})

let visitorModel=mongoose.model("visitors",visitorSchema)

module.exports=visitorModel;